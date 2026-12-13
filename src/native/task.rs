use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use crate::vm::CancelToken;
use crate::vm::value::{
    Obj, SCHEMA_TASK_ERROR, SCHEMA_TASK_HANDLE, StructData,
};

pub const TASK_ERR_PANICKED: &str = "panicked";
pub const TASK_ERR_RUNTIME: &str = "runtime_error";
pub const TASK_ERR_CANCELLED: &str = "cancelled";
pub const TASK_ERR_POOL_EXHAUSTED: &str = "pool_exhausted";
pub const TASK_ERR_SPAWN_FAILED: &str = "spawn_failed";
pub const TASK_ERR_TIMEOUT: &str = "timeout";

#[derive(Debug, Clone)]
pub enum TaskOutcome {
    Pending,
    Value(Obj),
    TaskError {
        kind: &'static str,
        message: String,
    },
}

struct TaskInner {
    outcome: TaskOutcome,
    worker_thread: Option<ThreadId>,
}

/// Shared synchronization & result state for a `Task<T>` handle.
pub struct TaskState {
    inner: Mutex<TaskInner>,
    cv: Condvar,
    cancel: CancelToken,
}

impl std::fmt::Debug for TaskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskState")
            .field("done", &self.is_done())
            .finish()
    }
}

pub fn make_task_error(kind: &str, message: impl Into<String>) -> Obj {
    let mut sd = StructData::new(SCHEMA_TASK_ERROR, 0, 2);
    sd.set_obj(0, Obj::str(kind));
    sd.set_obj(1, Obj::str(message.into()));
    Obj::Record(Arc::new(sd))
}

#[inline]
pub fn make_task_handle(state: Arc<TaskState>) -> Obj {
    Obj::Task(state)
}

#[inline]
pub fn extract_task(obj: &Obj) -> Option<Arc<TaskState>> {
    match obj.resolved() {
        Obj::Task(t) => Some(Arc::clone(t)),
        _ => None,
    }
}

fn outcome_to_obj(outcome: &TaskOutcome) -> Obj {
    match outcome {
        TaskOutcome::Value(obj) => obj.clone(),
        TaskOutcome::TaskError { kind, message } => make_task_error(kind, message.clone()),
        TaskOutcome::Pending => make_task_error(TASK_ERR_RUNTIME, "Task is still pending"),
    }
}

impl TaskState {
    pub(crate) fn new(cancel: CancelToken) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(TaskInner {
                outcome: TaskOutcome::Pending,
                worker_thread: None,
            }),
            cv: Condvar::new(),
            cancel,
        })
    }

    pub(crate) fn new_failed(cancel: CancelToken, kind: &'static str, message: String) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(TaskInner {
                outcome: TaskOutcome::TaskError { kind, message },
                worker_thread: None,
            }),
            cv: Condvar::new(),
            cancel,
        })
    }

    pub fn set_worker_thread(&self, id: ThreadId) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(guard.outcome, TaskOutcome::Pending) {
            guard.worker_thread = Some(id);
        }
    }

    /// Transitions a pending task to `Value(val)`. Single terminal transition.
    pub fn complete_value(&self, val: Obj) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(guard.outcome, TaskOutcome::Pending) {
            guard.outcome = TaskOutcome::Value(val);
            guard.worker_thread = None;
            self.cv.notify_all();
        }
    }

    /// Transitions a pending task to `TaskError`. Single terminal transition.
    pub fn complete_error(&self, kind: &'static str, message: impl Into<String>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(guard.outcome, TaskOutcome::Pending) {
            guard.outcome = TaskOutcome::TaskError {
                kind,
                message: message.into(),
            };
            guard.worker_thread = None;
            self.cv.notify_all();
        }
    }

    pub fn is_done(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !matches!(guard.outcome, TaskOutcome::Pending)
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn try_get_outcome(&self) -> Option<Obj> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(guard.outcome, TaskOutcome::Pending) {
            None
        } else {
            Some(outcome_to_obj(&guard.outcome))
        }
    }

    /// Waits until completion or `deadline` without checking caller cancellation.
    /// Used by `TaskScope` cleanup.
    pub fn wait_until(&self, deadline: Instant) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !matches!(guard.outcome, TaskOutcome::Pending) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }

    fn detect_caller_cancellation(
        caller_cancel: &CancelToken,
        caller_deadline: Option<Instant>,
        reset_flag: Option<&AtomicBool>,
    ) -> Option<(bool, &'static str)> {
        if caller_cancel.is_cancelled() {
            return Some((false, "Task cancelled"));
        }
        if reset_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Some((true, "Task interrupted"));
        }
        if caller_deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Some((true, "Task deadline exceeded"));
        }
        None
    }

    pub(crate) fn join_with_cancel(
        self: &Arc<Self>,
        caller_cancel: &CancelToken,
        caller_deadline: Option<Instant>,
        reset_flag: Option<&AtomicBool>,
    ) -> Result<Obj, &'static str> {
        self.join_until_with_cancel(None, caller_cancel, caller_deadline, reset_flag)
            .map(|opt| {
                opt.unwrap_or_else(|| {
                    make_task_error(TASK_ERR_RUNTIME, "Task join returned no outcome")
                })
            })
    }

    pub(crate) fn join_timeout_with_cancel(
        self: &Arc<Self>,
        timeout_ms: i64,
        caller_cancel: &CancelToken,
        caller_deadline: Option<Instant>,
        reset_flag: Option<&AtomicBool>,
    ) -> Result<Obj, &'static str> {
        let clamped_ms = timeout_ms.max(0) as u64;
        let local_deadline = Instant::now() + Duration::from_millis(clamped_ms);
        match self.join_until_with_cancel(
            Some(local_deadline),
            caller_cancel,
            caller_deadline,
            reset_flag,
        )? {
            Some(obj) => Ok(obj),
            None => Ok(make_task_error(
                TASK_ERR_TIMEOUT,
                format!("Task join timed out after {} ms", clamped_ms),
            )),
        }
    }

    /// Returns `Ok(Some(obj))` when task finished, `Ok(None)` when `local_deadline` expired
    /// without cancelling the target task, or `Err(reason)` if the caller was cancelled/interrupted.
    pub(crate) fn join_until_with_cancel(
        self: &Arc<Self>,
        local_deadline: Option<Instant>,
        caller_cancel: &CancelToken,
        caller_deadline: Option<Instant>,
        reset_flag: Option<&AtomicBool>,
    ) -> Result<Option<Obj>, &'static str> {
        let cur_tid = std::thread::current().id();
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(guard.outcome, TaskOutcome::Pending) {
                return Ok(Some(outcome_to_obj(&guard.outcome)));
            }
            if guard.worker_thread == Some(cur_tid) {
                return Ok(Some(make_task_error(
                    TASK_ERR_RUNTIME,
                    "Task cannot await or join itself",
                )));
            }
        }
        if let Some((trigger, reason)) =
            Self::detect_caller_cancellation(caller_cancel, caller_deadline, reset_flag)
        {
            if trigger {
                caller_cancel.cancel();
            }
            return Err(reason);
        }
        if local_deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Ok(None);
        }

        let wake_target = Arc::clone(self);
        let Some(wake_guard) = caller_cancel.register_wake(Arc::new(move || {
            let _guard = wake_target.inner.lock().unwrap_or_else(|e| e.into_inner());
            wake_target.cv.notify_all();
        })) else {
            // Re-check outcome once before returning caller cancellation.
            if let Some(done) = self.try_get_outcome() {
                return Ok(Some(done));
            }
            return Err("Task cancelled");
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !matches!(guard.outcome, TaskOutcome::Pending) {
                return Ok(Some(outcome_to_obj(&guard.outcome)));
            }
            if guard.worker_thread == Some(cur_tid) {
                return Ok(Some(make_task_error(
                    TASK_ERR_RUNTIME,
                    "Task cannot await or join itself",
                )));
            }
            if let Some((trigger, reason)) =
                Self::detect_caller_cancellation(caller_cancel, caller_deadline, reset_flag)
            {
                drop(guard);
                drop(wake_guard);
                if trigger {
                    caller_cancel.cancel();
                }
                return Err(reason);
            }
            let now = Instant::now();
            if let Some(dl) = local_deadline
                && now >= dl
            {
                return Ok(None);
            }

            let max_wait = if reset_flag.is_some() {
                Some(Duration::from_millis(20))
            } else {
                None
            };
            let wait = [local_deadline, caller_deadline]
                .into_iter()
                .flatten()
                .min()
                .map(|dl| dl.saturating_duration_since(now));
            let wait = match (wait, max_wait) {
                (Some(w), Some(m)) => Some(w.min(m)),
                (Some(w), None) => Some(w),
                (None, Some(m)) => Some(m),
                (None, None) => None,
            };

            guard = match wait {
                Some(d) => {
                    let (next, _) = self
                        .cv
                        .wait_timeout(guard, d)
                        .unwrap_or_else(|e| e.into_inner());
                    next
                }
                None => self.cv.wait(guard).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }
}

pub(crate) fn join_all_with_cancel(
    tasks: &[Arc<TaskState>],
    timeout_ms: Option<i64>,
    caller_cancel: &CancelToken,
    caller_deadline: Option<Instant>,
    reset_flag: Option<&AtomicBool>,
) -> Result<Vec<Obj>, &'static str> {
    if tasks.is_empty() {
        return Ok(Vec::new());
    }
    let group_deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms.max(0) as u64));
    let mut results: Vec<Option<Obj>> = vec![None; tasks.len()];

    for (idx, task) in tasks.iter().enumerate() {
        if let Some(done) = task.try_get_outcome() {
            results[idx] = Some(done);
            continue;
        }
        match task.join_until_with_cancel(
            group_deadline,
            caller_cancel,
            caller_deadline,
            reset_flag,
        )? {
            Some(done) => results[idx] = Some(done),
            None => {
                // Group deadline elapsed; cancel remaining pending tasks cleanly.
                break;
            }
        }
    }

    if let Some(ms) = timeout_ms {
        let clamped_ms = ms.max(0);
        let timeout_msg = format!("join_all_timeout timed out after {} ms", clamped_ms);
        let mut snapshot: std::collections::HashMap<*const TaskState, Option<Obj>> =
            std::collections::HashMap::with_capacity(tasks.len());
        // Phase 1: snapshot every unique handle BEFORE cancelling any pending tasks
        // so duplicate handles in `tasks` always observe the exact same outcome.
        for (idx, task) in tasks.iter().enumerate() {
            let ptr = Arc::as_ptr(task);
            if snapshot.contains_key(&ptr) {
                continue;
            }
            let outcome = if let Some(done) = results[idx].clone() {
                Some(done)
            } else {
                task.try_get_outcome()
            };
            snapshot.insert(ptr, outcome);
        }
        // Phase 2: cancel every unique handle that was still pending in the snapshot.
        for task in tasks {
            let ptr = Arc::as_ptr(task);
            if snapshot.get(&ptr).is_some_and(Option::is_none) {
                task.cancel();
            }
        }
        // Phase 3: distribute consistent outcomes to original positions.
        let mut out = Vec::with_capacity(tasks.len());
        for task in tasks {
            let ptr = Arc::as_ptr(task);
            match snapshot.get(&ptr).and_then(|o| o.as_ref()) {
                Some(done) => out.push(done.clone()),
                None => out.push(make_task_error(TASK_ERR_TIMEOUT, timeout_msg.clone())),
            }
        }
        Ok(out)
    } else {
        Ok(results
            .into_iter()
            .map(|r| {
                r.unwrap_or_else(|| make_task_error(TASK_ERR_RUNTIME, "Task join returned no outcome"))
            })
            .collect())
    }
}

/// Parent structured-concurrency scope for handle-backed `spawn` tasks.
/// Holds `Weak<TaskState>` so dropping user handles doesn't leak completed task values,
/// while leaving scope cancels and bounded-joins any still-active child tasks.
pub struct TaskScope {
    cancel_token: CancelToken,
    tasks: Mutex<Vec<Weak<TaskState>>>,
    closed: AtomicBool,
}

impl TaskScope {
    pub(crate) fn new(cancel_token: CancelToken) -> Arc<Self> {
        Arc::new(Self {
            cancel_token,
            tasks: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
        })
    }

    pub(crate) fn cancel_token(&self) -> &CancelToken {
        &self.cancel_token
    }

    pub(crate) fn register(&self, task: &Arc<TaskState>) {
        if self.closed.load(Ordering::Acquire) {
            task.cancel();
            return;
        }
        let mut guard = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 32 {
            guard.retain(|w| w.strong_count() > 0);
        }
        guard.push(Arc::downgrade(task));
    }

    pub(crate) fn close_and_drain(&self, wait_budget: Duration) -> usize {
        self.closed.store(true, Ordering::Release);
        self.cancel_token.cancel();
        let pending: Vec<Arc<TaskState>> = {
            let mut guard = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            let mut active = Vec::new();
            for w in guard.drain(..) {
                if let Some(t) = w.upgrade()
                    && !t.is_done()
                {
                    t.cancel();
                    active.push(t);
                }
            }
            active
        };
        if pending.is_empty() {
            return 0;
        }
        let deadline = Instant::now() + wait_budget;
        let mut unfinished = 0usize;
        for t in pending {
            if !t.wait_until(deadline) {
                unfinished += 1;
            }
        }
        unfinished
    }
}

pub(crate) struct TaskScopeGuard {
    scope: Arc<TaskScope>,
    wait_budget: Duration,
}

impl TaskScopeGuard {
    pub(crate) fn new(scope: Arc<TaskScope>, wait_budget: Duration) -> Self {
        Self { scope, wait_budget }
    }
}

impl Drop for TaskScopeGuard {
    fn drop(&mut self) {
        let _ = self.scope.close_and_drain(self.wait_budget);
    }
}

pub fn task_schema_id() -> u32 {
    SCHEMA_TASK_HANDLE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_state_single_terminal_transition_and_concurrent_joins() {
        let tok = CancelToken::new();
        let st = TaskState::new(tok.clone());
        let s1 = Arc::clone(&st);
        let s2 = Arc::clone(&st);
        let c1 = CancelToken::new();
        let c2 = CancelToken::new();

        let h1 = std::thread::spawn(move || s1.join_with_cancel(&c1, None, None));
        let h2 = std::thread::spawn(move || s2.join_with_cancel(&c2, None, None));

        std::thread::sleep(Duration::from_millis(10));
        assert!(!st.is_done());
        st.complete_value(Obj::boxed_int(42));
        st.complete_error(TASK_ERR_CANCELLED, "late error ignored");

        assert!(st.is_done());
        assert_eq!(h1.join().unwrap().unwrap(), Obj::boxed_int(42));
        assert_eq!(h2.join().unwrap().unwrap(), Obj::boxed_int(42));
        // Repeated join returns the same cached result.
        assert_eq!(
            st.join_with_cancel(&CancelToken::new(), None, None).unwrap(),
            Obj::boxed_int(42)
        );
    }

    #[test]
    fn task_join_timeout_does_not_cancel_and_scope_cleans_up() {
        let scope_tok = CancelToken::new();
        let scope = TaskScope::new(scope_tok.clone());
        let child_tok = scope_tok.child();
        let st = TaskState::new(child_tok.clone());
        scope.register(&st);

        let to = st
            .join_timeout_with_cancel(5, &CancelToken::new(), None, None)
            .unwrap();
        assert!(!st.is_done());
        assert!(!child_tok.is_cancelled());
        assert_eq!(to.format_obj(), "Task join timed out after 5 ms");

        // Scope drain cancels active child task.
        let st_bg = Arc::clone(&st);
        let tok_bg = child_tok.clone();
        std::thread::spawn(move || {
            while !tok_bg.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            st_bg.complete_error(TASK_ERR_CANCELLED, "cancelled by scope");
        });
        assert_eq!(scope.close_and_drain(Duration::from_millis(200)), 0);
        assert!(st.is_done());
    }
}
