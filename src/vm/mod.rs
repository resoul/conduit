pub mod exec;
pub(crate) mod exec_app;
pub(crate) mod exec_cache;
pub(crate) mod exec_chan;
pub(crate) mod exec_cold;
pub mod exec_cron;
pub mod exec_db;
pub(crate) mod exec_fs;
pub(crate) mod exec_grpc;
pub(crate) mod exec_http;
pub(crate) mod exec_jwt;
pub(crate) mod exec_lock;
pub(crate) mod exec_mail;
pub(crate) mod exec_map;
pub(crate) mod exec_metrics;
pub(crate) mod exec_redis;
pub(crate) mod exec_sys;
pub(crate) mod exec_topic;
pub(crate) mod exec_union;
pub(crate) mod exec_ws;
pub mod opcode;
pub mod permissions;
pub mod pipeline;
pub(crate) mod pipeline_leaf;
pub mod string;
pub mod value;
#[cfg(test)]
mod tests;

pub use permissions::{NetRule, Permissions, PermissionsBuilder};

use std::sync::{
    Arc, Condvar, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use value::{Obj, StructData};

use crate::ir::Module;

pub const MAX_CALL_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    pub message: String,
    pub(crate) retry_after_secs: Option<u32>,
}

impl RuntimeError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub(crate) fn overloaded(message: impl Into<String>, retry_after_secs: u32) -> Self {
        Self {
            message: message.into(),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    pub fn retry_after_secs(&self) -> Option<u32> {
        self.retry_after_secs
    }
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Runtime error: {}", self.message)
    }
}

impl std::error::Error for RuntimeError {}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CallFrame {
    pub func_id: u32,
    pub return_ip: u32,
    pub s_base: u32,
    pub o_base: u32,
    pub prev_closure_slot: u32,
    pub ret_reg: u16,
}

impl CallFrame {
    #[inline(always)]
    pub(crate) fn pack_closure_slot(slot: usize) -> u32 {
        if slot == usize::MAX {
            u32::MAX
        } else {
            slot as u32
        }
    }

    #[inline(always)]
    pub(crate) fn unpack_closure_slot(self) -> usize {
        if self.prev_closure_slot == u32::MAX {
            usize::MAX
        } else {
            self.prev_closure_slot as usize
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExecResult {
    Scalar(u64),
    Obj(Obj),
    Void,
}

pub(crate) struct DbConnSlot {
    pub(crate) generation: u32,
    pub(crate) conn: Option<crate::native::db::SqlConn>,
    pub(crate) owner: Option<Arc<crate::native::db_pool::DbPoolState>>,
}

#[derive(Clone)]
pub(crate) struct DbPoolSlot {
    pub(crate) generation: u32,
    pub(crate) pool: Option<Arc<crate::native::db_pool::DbPoolState>>,
}

#[derive(Default)]
pub(crate) struct SpawnTracker {
    active: std::sync::Mutex<usize>,
    cv: std::sync::Condvar,
}

impl SpawnTracker {
    pub(crate) fn on_spawn(&self) {
        if let Ok(mut guard) = self.active.lock() {
            *guard += 1;
        }
    }

    pub(crate) fn on_finish(&self) {
        if let Ok(mut guard) = self.active.lock() {
            *guard = guard.saturating_sub(1);
            if *guard == 0 {
                self.cv.notify_all();
            }
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active.lock().map(|g| *g).unwrap_or(0)
    }

    pub(crate) fn wait_idle(&self, timeout: std::time::Duration) {
        let deadline = std::time::Instant::now() + timeout;
        if let Ok(mut guard) = self.active.lock() {
            while *guard > 0 {
                let now = std::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let (g, _) = match self.cv.wait_timeout(guard, deadline - now) {
                    Ok(res) => res,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard = g;
            }
        }
    }
}

struct CancelTokenInner {
    cancelled: AtomicBool,
    wait_mu: Mutex<()>,
    wait_cv: Condvar,
    children: Mutex<Vec<Weak<CancelTokenInner>>>,
}

/// Hierarchical, thread-safe cancellation token used to interrupt sleeping background tasks.
#[derive(Clone)]
pub(crate) struct CancelToken {
    inner: Arc<CancelTokenInner>,
}

impl std::fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(CancelTokenInner {
                cancelled: AtomicBool::new(false),
                wait_mu: Mutex::new(()),
                wait_cv: Condvar::new(),
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    pub(crate) fn cancelled() -> Self {
        Self {
            inner: Arc::new(CancelTokenInner {
                cancelled: AtomicBool::new(true),
                wait_mu: Mutex::new(()),
                wait_cv: Condvar::new(),
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    #[inline]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn cancel(&self) {
        let mut stack = vec![Arc::clone(&self.inner)];
        while let Some(node) = stack.pop() {
            if node.cancelled.swap(true, Ordering::AcqRel) {
                continue;
            }
            {
                let _guard = node.wait_mu.lock().unwrap_or_else(|e| e.into_inner());
                node.wait_cv.notify_all();
            }
            let weak_children = {
                let mut guard = node.children.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            for w in weak_children {
                if let Some(child) = w.upgrade() {
                    stack.push(child);
                }
            }
        }
    }

    pub(crate) fn child(&self) -> Self {
        if self.is_cancelled() {
            return Self::cancelled();
        }
        let child = Self::new();
        {
            let mut guard = self
                .inner
                .children
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.inner.cancelled.load(Ordering::Acquire) {
                return Self::cancelled();
            }
            if guard.len() >= 16 || guard.len() == guard.capacity() {
                guard.retain(|w| w.strong_count() > 0);
            }
            guard.push(Arc::downgrade(&child.inner));
        }
        child
    }

    pub(crate) fn sleep_interruptible(&self, duration: std::time::Duration) -> bool {
        if self.is_cancelled() {
            return true;
        }
        if duration.is_zero() {
            return false;
        }
        let deadline = std::time::Instant::now() + duration;
        let mut guard = self.inner.wait_mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.inner.cancelled.load(Ordering::Acquire) {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .inner
                .wait_cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

pub(crate) struct VmHostState {
    pub(crate) fs_readers: Vec<Option<std::io::BufReader<std::fs::File>>>,
    pub(crate) fs_writers: Vec<Option<std::io::BufWriter<std::fs::File>>>,
    pub(crate) routers: Vec<crate::native::http::RouterState>,
    pub(crate) http_clients: Vec<crate::native::http::HttpClientState>,
    pub(crate) db_conns: Vec<DbConnSlot>,
    pub(crate) db_conn_free: Vec<usize>,
    pub(crate) db_pools: Vec<DbPoolSlot>,
    pub(crate) db_pool_free: Vec<usize>,
    pub(crate) cron_schedulers: Vec<Option<crate::native::cron::CronSchedulerState>>,
    pub(crate) app_handles: Vec<Option<crate::vm::exec_app::AppHandleState>>,
    pub(crate) cached_http_req: Option<(Arc<StructData>, Arc<StructData>)>,
    pub(crate) spawn_tracker: Arc<SpawnTracker>,
    pub(crate) cancel_token: CancelToken,
    pub(crate) shared_module: Option<Arc<Module>>,
    pub(crate) lifecycle_started: bool,
    pub(crate) lifecycle_stopped: bool,
    pub(crate) permissions: Arc<Permissions>,
    pub(crate) password_hash_gate: Option<Arc<crate::native::crypto::PasswordHashGate>>,
    pub(crate) test_mocks: std::collections::HashMap<u32, (Obj, Option<usize>, i64)>,
    pub(crate) mock_closures: Vec<Obj>,
    pub(crate) coverage: Option<CoverageCollector>,
    pub(crate) fuel_remaining: Option<u64>,
    pub(crate) exec_deadline: Option<std::time::Instant>,
    pub(crate) exec_reset_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub(crate) cancel_check_countdown: u16,
    pub(crate) op_pairs: Option<std::collections::HashMap<(&'static str, &'static str), u64>>,
    pub(crate) prev_op_name: Option<&'static str>,
}

#[derive(Debug, Default, Clone)]
pub struct CoverageCollector {
    pub hit_funcs: std::collections::HashSet<u32>,
    pub hit_lines: std::collections::HashSet<(u16, u32)>,
}

pub(crate) const MOCK_CLOSURE_BIT: usize = 0x8000_0000;

impl Default for VmHostState {
    fn default() -> Self {
        Self {
            fs_readers: Vec::new(),
            fs_writers: Vec::new(),
            routers: Vec::new(),
            http_clients: Vec::new(),
            db_conns: Vec::new(),
            db_conn_free: Vec::new(),
            db_pools: Vec::new(),
            db_pool_free: Vec::new(),
            cron_schedulers: Vec::new(),
            app_handles: Vec::new(),
            cached_http_req: None,
            spawn_tracker: Arc::default(),
            cancel_token: CancelToken::new(),
            shared_module: None,
            lifecycle_started: false,
            lifecycle_stopped: false,
            permissions: Arc::new(Permissions::allow_all()),
            password_hash_gate: None,
            test_mocks: std::collections::HashMap::new(),
            mock_closures: Vec::new(),
            coverage: None,
            fuel_remaining: None,
            exec_deadline: None,
            exec_reset_flag: None,
            cancel_check_countdown: 0,
            op_pairs: None,
            prev_op_name: None,
        }
    }
}

impl VmHostState {
    #[inline]
    pub(crate) fn insert_db_conn(
        &mut self,
        conn: crate::native::db::SqlConn,
        owner: Option<Arc<crate::native::db_pool::DbPoolState>>,
    ) -> u64 {
        if let Some(idx) = self.db_conn_free.pop() {
            let slot = &mut self.db_conns[idx];
            slot.conn = Some(conn);
            slot.owner = owner;
            ((slot.generation as u64) << 32) | (idx as u64)
        } else {
            let idx = self.db_conns.len();
            self.db_conns.push(DbConnSlot {
                generation: 0,
                conn: Some(conn),
                owner,
            });
            idx as u64
        }
    }

    #[inline]
    pub(crate) fn get_db_conn(&self, handle: u64) -> Option<&crate::native::db::SqlConn> {
        let idx = (handle & 0xFFFF_FFFF) as usize;
        let generation = (handle >> 32) as u32;
        let slot = self.db_conns.get(idx)?;
        if slot.generation != generation {
            return None;
        }
        slot.conn.as_ref()
    }

    #[inline]
    pub(crate) fn take_db_conn(
        &mut self,
        handle: u64,
    ) -> Option<(
        crate::native::db::SqlConn,
        Option<Arc<crate::native::db_pool::DbPoolState>>,
    )> {
        let idx = (handle & 0xFFFF_FFFF) as usize;
        let generation = (handle >> 32) as u32;
        let slot = self.db_conns.get_mut(idx)?;
        if slot.generation != generation {
            return None;
        }
        let conn = slot.conn.take()?;
        let owner = slot.owner.take();
        slot.generation = slot.generation.wrapping_add(1);
        self.db_conn_free.push(idx);
        Some((conn, owner))
    }

    #[inline]
    pub(crate) fn insert_db_pool(
        &mut self,
        pool: Arc<crate::native::db_pool::DbPoolState>,
    ) -> u64 {
        if let Some(idx) = self.db_pool_free.pop() {
            let slot = &mut self.db_pools[idx];
            slot.pool = Some(pool);
            ((slot.generation as u64) << 32) | (idx as u64)
        } else {
            let idx = self.db_pools.len();
            self.db_pools.push(DbPoolSlot {
                generation: 0,
                pool: Some(pool),
            });
            idx as u64
        }
    }

    #[inline]
    pub(crate) fn get_db_pool(
        &self,
        handle: u64,
    ) -> Option<Arc<crate::native::db_pool::DbPoolState>> {
        let idx = (handle & 0xFFFF_FFFF) as usize;
        let generation = (handle >> 32) as u32;
        let slot = self.db_pools.get(idx)?;
        if slot.generation != generation {
            return None;
        }
        slot.pool.clone()
    }

    #[inline]
    pub(crate) fn take_db_pool(
        &mut self,
        handle: u64,
    ) -> Option<Arc<crate::native::db_pool::DbPoolState>> {
        let idx = (handle & 0xFFFF_FFFF) as usize;
        let generation = (handle >> 32) as u32;
        let slot = self.db_pools.get_mut(idx)?;
        if slot.generation != generation {
            return None;
        }
        let pool = slot.pool.take()?;
        slot.generation = slot.generation.wrapping_add(1);
        self.db_pool_free.push(idx);
        Some(pool)
    }
}

pub struct Vm {
    pub scalars: Vec<u64>,
    pub objs: Vec<Obj>,
    frames: Box<[CallFrame; MAX_CALL_DEPTH]>,
    frame_depth: usize,
    pub script_args: Option<Vec<String>>,
    pub(crate) exec_hooks: u8,
    pub(crate) host: Box<VmHostState>,
}

impl Vm {
    pub fn new() -> Self {
        Self::with_permissions(Permissions::allow_all())
    }

    /// Creates a VM instance enforcing the given runtime capability [`Permissions`].
    pub fn with_permissions(permissions: Permissions) -> Self {
        let mut host = Box::<VmHostState>::default();
        host.permissions = Arc::new(permissions);
        Self {
            scalars: vec![0u64; 4096],
            objs: vec![Obj::Empty; 4096],
            frames: Box::new([CallFrame::default(); MAX_CALL_DEPTH]),
            frame_depth: 0,
            script_args: None,
            exec_hooks: 0,
            host,
        }
    }

    pub fn enable_coverage(&mut self) {
        self.host.coverage = Some(CoverageCollector::default());
        self.exec_hooks |= 2;
    }

    pub fn take_coverage(&mut self) -> Option<CoverageCollector> {
        self.exec_hooks &= !2;
        self.host.coverage.take()
    }

    pub fn set_fuel(&mut self, max_ops: u64) {
        self.host.fuel_remaining = Some(max_ops);
        self.exec_hooks |= 4;
    }

    pub fn clear_fuel(&mut self) {
        self.host.fuel_remaining = None;
        self.exec_hooks &= !4;
    }

    pub fn call_with_fuel(
        &mut self,
        module: &Module,
        func_id: u32,
        scalar_args: &[u64],
        obj_args: &[Obj],
        max_ops: u64,
    ) -> Result<ExecResult, RuntimeError> {
        self.set_fuel(max_ops);
        let res = self.call(module, func_id, scalar_args, obj_args);
        self.clear_fuel();
        res
    }

    pub fn enable_op_profile(&mut self) {
        self.host.op_pairs = Some(std::collections::HashMap::new());
        self.host.prev_op_name = None;
        self.exec_hooks |= 8;
    }

    pub fn take_op_profile(
        &mut self,
    ) -> Option<std::collections::HashMap<(&'static str, &'static str), u64>> {
        self.exec_hooks &= !8;
        self.host.prev_op_name = None;
        self.host.op_pairs.take()
    }

    pub(crate) fn set_call_cancellation(
        &mut self,
        deadline: Option<std::time::Instant>,
        reset_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) {
        self.host.exec_deadline = deadline;
        self.host.exec_reset_flag = reset_flag;
        self.host.cancel_check_countdown = 1024;
        self.exec_hooks |= 16;
    }

    pub(crate) fn clear_call_cancellation(&mut self) {
        self.exec_hooks &= !16;
        self.host.exec_deadline = None;
        self.host.exec_reset_flag = None;
        self.host.cancel_check_countdown = 0;
    }

    pub(crate) fn check_call_cancelled(&self) -> Option<&'static str> {
        if let Some(ref flag) = self.host.exec_reset_flag
            && flag.load(std::sync::atomic::Ordering::Acquire)
        {
            self.host.cancel_token.cancel();
            return Some("RPC call cancelled");
        }
        if let Some(dl) = self.host.exec_deadline
            && std::time::Instant::now() >= dl
        {
            self.host.cancel_token.cancel();
            return Some("RPC deadline exceeded");
        }
        if self.host.cancel_token.is_cancelled() {
            return Some("RPC call cancelled");
        }
        None
    }

    #[inline]
    pub(crate) fn resolve_closure_obj(&self, slot: usize) -> Option<&Obj> {
        if slot == usize::MAX {
            None
        } else if (slot & MOCK_CLOSURE_BIT) != 0 {
            self.host.mock_closures.get(slot & !MOCK_CLOSURE_BIT)
        } else {
            self.objs.get(slot)
        }
    }

    /// Replaces the VM's capability policy.
    pub fn set_permissions(&mut self, permissions: Permissions) {
        self.host.permissions = Arc::new(permissions);
    }

    /// Returns a reference to the active runtime capability policy.
    pub fn permissions(&self) -> &Permissions {
        &self.host.permissions
    }

    pub(crate) fn password_hash_gate(&self) -> &Arc<crate::native::crypto::PasswordHashGate> {
        match self.host.password_hash_gate.as_ref() {
            Some(gate) => gate,
            None => crate::native::crypto::default_password_hash_gate(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_password_hash_gate(
        &mut self,
        gate: Arc<crate::native::crypto::PasswordHashGate>,
    ) {
        self.host.password_hash_gate = Some(gate);
    }

    #[inline(always)]
    fn push_frame(&mut self, frame: CallFrame) -> Result<(), RuntimeError> {
        if self.frame_depth >= MAX_CALL_DEPTH {
            return Err(exec_cold::err_call_depth());
        }
        #[cfg(feature = "checked-vm")]
        {
            self.frames[self.frame_depth] = frame;
        }
        #[cfg(not(feature = "checked-vm"))]
        {
            // SAFETY: `self.frame_depth < MAX_CALL_DEPTH`, matching `self.frames.len()`.
            unsafe { *self.frames.get_unchecked_mut(self.frame_depth) = frame };
        }
        self.frame_depth += 1;
        Ok(())
    }

    #[inline(always)]
    fn pop_frame(&mut self, base_depth: usize) -> Option<CallFrame> {
        if self.frame_depth == base_depth {
            return None;
        }
        self.frame_depth -= 1;
        #[cfg(feature = "checked-vm")]
        {
            Some(self.frames[self.frame_depth])
        }
        #[cfg(not(feature = "checked-vm"))]
        {
            // SAFETY: `self.frame_depth` was strictly above `base_depth` and `< MAX_CALL_DEPTH`.
            Some(unsafe { *self.frames.get_unchecked(self.frame_depth) })
        }
    }

    #[inline(always)]
    pub(crate) fn ensure_capacity(&mut self, s_needed: usize, o_needed: usize) {
        if s_needed > self.scalars.len() {
            self.grow_scalars(s_needed);
        }
        if o_needed > self.objs.len() {
            self.grow_objs(o_needed);
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_scalars(&mut self, needed: usize) {
        let new_len = needed.next_power_of_two().max(4096);
        self.scalars.resize(new_len, 0);
    }

    #[cold]
    #[inline(never)]
    fn grow_objs(&mut self, needed: usize) {
        let new_len = needed.next_power_of_two().max(4096);
        self.objs.resize(new_len, Obj::Empty);
    }

    #[inline]
    pub fn clear_obj_range(&mut self, start: usize, count: usize) {
        if count > 0 {
            for slot in &mut self.objs[start..start + count] {
                if !matches!(slot, Obj::Empty) {
                    *slot = Obj::Empty;
                }
            }
        }
    }

    pub fn open_db(&mut self, url: &str) -> Result<usize, crate::native::db::DbErr> {
        let conn = crate::native::db::SqlConn::open(url)?;
        let handle = self.host.insert_db_conn(conn, None);
        Ok(handle as usize)
    }

    pub(crate) fn invoke_one_obj_arg_cb(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        cb: &Obj,
        arg0: Obj,
        ret_tag: u8,
    ) -> Result<Obj, RuntimeError> {
        let (func_id, has_closure) = match cb {
            Obj::Func(fid) => (*fid, false),
            Obj::Closure(cd) => (cd.func_id, true),
            _ => return Err(exec_cold::err_msg("Expected callback function")),
        };
        let closure_slot = if has_closure {
            self.ensure_capacity(s_top, o_top + 1);
            self.objs[o_top] = cb.clone();
            o_top
        } else {
            usize::MAX
        };
        let child_s = s_top;
        let child_o = if has_closure { o_top + 1 } else { o_top };
        let func = &module.functions[func_id as usize];
        let used_objs = (func.num_objs as usize).max(1);
        self.ensure_capacity(
            child_s + func.num_scalars.max(1) as usize,
            child_o + used_objs,
        );
        self.objs[child_o] = arg0;
        let res = self.exec_from(module, func_id, child_s, child_o, closure_slot);
        self.clear_obj_range(child_o, used_objs);
        if has_closure {
            self.objs[o_top] = Obj::Empty;
        }
        match res? {
            ExecResult::Void => Ok(Obj::Empty),
            ExecResult::Obj(o) => Ok(o),
            ExecResult::Scalar(bits) => Ok(match ret_tag {
                2 => Obj::boxed_float(bits),
                3 => Obj::boxed_bool(bits != 0),
                _ => Obj::boxed_int(bits as i64),
            }),
        }
    }

    pub(crate) fn invoke_zero_arg_cb(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        cb: &Obj,
        ret_tag: u8,
    ) -> Result<Obj, RuntimeError> {
        let (func_id, has_closure) = match cb {
            Obj::Func(fid) => (*fid, false),
            Obj::Closure(cd) => (cd.func_id, true),
            _ => return Err(exec_cold::err_msg("Expected callback function")),
        };
        let closure_slot = if has_closure {
            self.ensure_capacity(s_top, o_top + 1);
            self.objs[o_top] = cb.clone();
            o_top
        } else {
            usize::MAX
        };
        let child_s = s_top;
        let child_o = if has_closure { o_top + 1 } else { o_top };
        let func = &module.functions[func_id as usize];
        let used_objs = (func.num_objs as usize).max(1);
        self.ensure_capacity(
            child_s + func.num_scalars.max(1) as usize,
            child_o + used_objs,
        );
        let res = self.exec_from(module, func_id, child_s, child_o, closure_slot);
        self.clear_obj_range(child_o, used_objs);
        if has_closure {
            self.objs[o_top] = Obj::Empty;
        }
        match res? {
            ExecResult::Void => Ok(Obj::Empty),
            ExecResult::Obj(o) => Ok(o),
            ExecResult::Scalar(bits) => Ok(match ret_tag {
                2 => Obj::boxed_float(bits),
                3 => Obj::boxed_bool(bits != 0),
                _ => Obj::boxed_int(bits as i64),
            }),
        }
    }

    pub fn call_scalar(
        &mut self,
        module: &Module,
        func_id: u32,
        scalar_args: &[u64],
        obj_args: &[Obj],
    ) -> Result<u64, RuntimeError> {
        match self.call(module, func_id, scalar_args, obj_args)? {
            ExecResult::Scalar(v) => Ok(v),
            ExecResult::Void => Ok(0),
            ExecResult::Obj(_) => Err(RuntimeError::new("Expected scalar return value")),
        }
    }

    pub fn call_obj(
        &mut self,
        module: &Module,
        func_id: u32,
        scalar_args: &[u64],
        obj_args: &[Obj],
    ) -> Result<Obj, RuntimeError> {
        match self.call(module, func_id, scalar_args, obj_args)? {
            ExecResult::Obj(v) => Ok(v),
            _ => Err(RuntimeError::new("Expected object return value")),
        }
    }

    pub(crate) fn run_module_on_start(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
    ) -> Result<(), String> {
        self.host.lifecycle_started = true;
        for &fid in &module.on_start_funcs {
            match self.invoke_zero_arg_cb(module, s_top, o_top, &Obj::Func(fid), 0) {
                Ok(obj)
                    if crate::native::validation::is_err_or_nil_obj(module, &obj)
                        && !matches!(obj, Obj::Empty) =>
                {
                    return Err(format!("on start hook failed: {}", obj.format_obj()));
                }
                Ok(_) => {}
                Err(e) => return Err(e.message),
            }
        }
        exec_map::flush_stdout();
        Ok(())
    }

    pub(crate) fn run_module_on_stop(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
    ) -> Result<(), String> {
        self.host.lifecycle_stopped = true;
        let mut first_err: Option<String> = None;
        for &fid in module.on_stop_funcs.iter().rev() {
            match self.invoke_zero_arg_cb(module, s_top, o_top, &Obj::Func(fid), 0) {
                Ok(obj)
                    if crate::native::validation::is_err_or_nil_obj(module, &obj)
                        && !matches!(obj, Obj::Empty) =>
                {
                    if first_err.is_none() {
                        first_err = Some(format!("on stop hook failed: {}", obj.format_obj()));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.message);
                    }
                }
            }
        }
        exec_map::flush_stdout();
        match first_err {
            Some(msg) => Err(msg),
            None => Ok(()),
        }
    }

    pub fn call(
        &mut self,
        module: &Module,
        func_id: u32,
        scalar_args: &[u64],
        obj_args: &[Obj],
    ) -> Result<ExecResult, RuntimeError> {
        module.validate().map_err(RuntimeError::new)?;
        let func = module
            .functions
            .get(func_id as usize)
            .ok_or_else(|| RuntimeError::new(format!("Function {} not found", func_id)))?;
        if scalar_args.len() != func.scalar_params as usize
            || obj_args.len() != func.obj_params as usize
        {
            return Err(RuntimeError::new(format!(
                "Arity mismatch calling '{}': expected ({}, {}), got ({}, {})",
                func.name,
                func.scalar_params,
                func.obj_params,
                scalar_args.len(),
                obj_args.len()
            )));
        }
        let is_lifecycle_hook = module.on_start_funcs.contains(&func_id)
            || module.on_stop_funcs.contains(&func_id);
        self.host.lifecycle_started = false;
        self.host.lifecycle_stopped = false;
        if !is_lifecycle_hook && !module.on_start_funcs.is_empty() {
            self.run_module_on_start(module, 0, 0)
                .map_err(RuntimeError::new)?;
        }
        self.frame_depth = 0;
        self.ensure_capacity(func.num_scalars as usize, func.num_objs as usize);
        if !scalar_args.is_empty() {
            self.scalars[..scalar_args.len()].copy_from_slice(scalar_args);
        }
        for (idx, obj) in obj_args.iter().enumerate() {
            self.objs[idx] = obj.clone();
        }
        let res = self.exec_from(module, func_id, 0, 0, usize::MAX);
        if !is_lifecycle_hook && self.host.spawn_tracker.active_count() > 0 {
            self.host
                .spawn_tracker
                .wait_idle(std::time::Duration::from_secs(5));
        }
        if !is_lifecycle_hook
            && !module.on_stop_funcs.is_empty()
            && !self.host.lifecycle_stopped
        {
            let stop_res = self.run_module_on_stop(module, 0, 0);
            if res.is_ok() {
                stop_res.map_err(RuntimeError::new)?;
            }
        }
        exec_map::flush_stdout();
        res
    }
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod cancel_tests {
    use super::CancelToken;
    use std::time::{Duration, Instant};

    #[test]
    fn cancel_token_hierarchy_immediate_wakeup_and_weak_pruning() {
        let root = CancelToken::new();
        let child_a = root.child();
        let child_b = root.child();
        let grandchild_a = child_a.child();

        // Sibling isolation: cancelling child_a cancels grandchild_a, leaving root & child_b active.
        let t_grand = grandchild_a.clone();
        let handle = std::thread::spawn(move || {
            let start = Instant::now();
            let interrupted = t_grand.sleep_interruptible(Duration::from_secs(30));
            (interrupted, start.elapsed())
        });
        std::thread::sleep(Duration::from_millis(15));
        child_a.cancel();

        let (interrupted, elapsed) = handle.join().unwrap();
        assert!(interrupted, "sleep must wake on parent cancellation");
        assert!(
            elapsed < Duration::from_millis(500),
            "cancel wakeup took {:?}",
            elapsed
        );
        assert!(child_a.is_cancelled());
        assert!(grandchild_a.is_cancelled());
        assert!(!root.is_cancelled());
        assert!(!child_b.is_cancelled());

        // Creating a child from an already-cancelled token yields a cancelled token.
        assert!(child_a.child().is_cancelled());

        // Zero duration completes immediately without false cancellation.
        assert!(!child_b.sleep_interruptible(Duration::ZERO));

        // Cancelling root cancels child_b.
        let t_b = child_b.clone();
        let handle_b = std::thread::spawn(move || {
            let start = Instant::now();
            let interrupted = t_b.sleep_interruptible(Duration::from_secs(30));
            (interrupted, start.elapsed())
        });
        std::thread::sleep(Duration::from_millis(15));
        root.cancel();
        let (interrupted_b, elapsed_b) = handle_b.join().unwrap();
        assert!(interrupted_b);
        assert!(elapsed_b < Duration::from_millis(500));

        // High-churn child creation prunes dropped Weak references instead of growing unboundedly.
        let churn_parent = CancelToken::new();
        for _ in 0..1000 {
            let tmp = churn_parent.child();
            drop(tmp);
        }
        let retained = churn_parent.inner.children.lock().unwrap().len();
        assert!(retained < 64, "expected weak pruning, got {retained} retained");
    }
}
