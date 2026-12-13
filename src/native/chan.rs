use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::vm::value::Obj;

pub const CHAN_OPEN: u8 = 0;
pub const CHAN_SEND: u8 = 1;
pub const CHAN_TRY_SEND: u8 = 2;
pub const CHAN_RECV: u8 = 3;
pub const CHAN_TRY_RECV: u8 = 4;
pub const CHAN_RECV_TIMEOUT: u8 = 5;
pub const CHAN_CLOSE: u8 = 6;
pub const CHAN_LEN: u8 = 7;
pub const CHAN_CAP: u8 = 8;
pub const CHAN_IS_EMPTY: u8 = 9;
pub const CHAN_IS_CLOSED: u8 = 10;
pub const CHAN_FAIL: u8 = 11;

pub enum ChanTryRecv {
    Item(Obj),
    Empty,
    Closed,
}

type StreamWaker = Arc<dyn Fn() + Send + Sync>;

struct ChanInner {
    queue: VecDeque<Obj>,
    capacity: usize,
    closed: bool,
    error: Option<Obj>,
    waker: Option<StreamWaker>,
}

/// Thread-safe bounded or unbounded FIFO channel shared across `spawn` and HTTP worker threads.
pub struct ChannelState {
    inner: Mutex<ChanInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl std::fmt::Debug for ChannelState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelState").finish()
    }
}

impl ChannelState {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(ChanInner {
                queue: VecDeque::with_capacity(capacity.min(256)),
                capacity,
                closed: false,
                error: None,
                waker: None,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    pub fn set_waker(&self, waker: Option<StreamWaker>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.waker = waker;
    }

    pub fn clear_waker(&self) {
        self.set_waker(None);
    }

    pub fn send(&self, val: Obj) -> bool {
        self.send_with_wait(val, || Ok::<_, std::convert::Infallible>(None))
            .unwrap()
    }

    // The callback runs under the channel lock and must not re-enter the channel.
    pub(crate) fn send_with_wait<E>(
        &self,
        val: Obj,
        mut next_wait: impl FnMut() -> Result<Option<Duration>, E>,
    ) -> Result<bool, E> {
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let wait = next_wait()?;
                if guard.closed {
                    return Ok(false);
                }
                if guard.capacity == 0 || guard.queue.len() < guard.capacity {
                    break;
                }
                guard = match wait {
                    Some(duration) => self
                        .not_full
                        .wait_timeout(guard, duration)
                        .unwrap_or_else(|e| e.into_inner())
                        .0,
                    None => self.not_full.wait(guard).unwrap_or_else(|e| e.into_inner()),
                };
            }
            guard.queue.push_back(val);
            self.not_empty.notify_one();
            guard.waker.clone()
        };
        if let Some(w) = waker {
            w();
        }
        Ok(true)
    }

    pub fn try_send(&self, val: Obj) -> bool {
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed || (guard.capacity > 0 && guard.queue.len() >= guard.capacity) {
                return false;
            }
            guard.queue.push_back(val);
            self.not_empty.notify_one();
            guard.waker.clone()
        };
        if let Some(w) = waker {
            w();
        }
        true
    }

    pub fn recv(&self) -> Option<Obj> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while guard.queue.is_empty() && !guard.closed {
            guard = self.not_empty.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if let Some(val) = guard.queue.pop_front() {
            self.not_full.notify_one();
            Some(val)
        } else {
            None
        }
    }

    pub fn try_recv(&self) -> Option<Obj> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(val) = guard.queue.pop_front() {
            self.not_full.notify_one();
            Some(val)
        } else {
            None
        }
    }

    pub fn try_recv_stream(&self) -> ChanTryRecv {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(val) = guard.queue.pop_front() {
            self.not_full.notify_one();
            ChanTryRecv::Item(val)
        } else if guard.closed {
            ChanTryRecv::Closed
        } else {
            ChanTryRecv::Empty
        }
    }

    pub fn recv_timeout(&self, timeout_ms: i64) -> Option<Obj> {
        if timeout_ms <= 0 {
            return self.try_recv();
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while guard.queue.is_empty() && !guard.closed {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next_guard, res) = self
                .not_empty
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if res.timed_out() && guard.queue.is_empty() {
                return None;
            }
        }
        if let Some(val) = guard.queue.pop_front() {
            self.not_full.notify_one();
            Some(val)
        } else {
            None
        }
    }

    pub fn close(&self) {
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            self.not_empty.notify_all();
            self.not_full.notify_all();
            guard.waker.clone()
        };
        if let Some(w) = waker {
            w();
        }
    }

    /// Closes the channel and attaches a failure error value for downstream consumers.
    /// Returns `true` if this call transitioned the channel from open to failed, or `false` if already closed.
    pub fn fail(&self, err: Obj) -> bool {
        let (transitioned, waker) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed {
                return false;
            }
            guard.closed = true;
            guard.error = Some(err);
            self.not_empty.notify_all();
            self.not_full.notify_all();
            (true, guard.waker.clone())
        };
        if let Some(w) = waker {
            w();
        }
        transitioned
    }

    /// Returns a cloned error attached via `fail`, if any.
    pub fn error(&self) -> Option<Obj> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .error
            .clone()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).queue.len()
    }

    pub fn cap(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).capacity
    }

    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .is_empty()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).closed
    }
}

pub fn open_channel_arc(capacity: i64) -> Arc<ChannelState> {
    let cap = if capacity <= 0 { 0 } else { capacity as usize };
    Arc::new(ChannelState::new(cap))
}

#[inline]
pub fn make_chan_handle(ch: Arc<ChannelState>) -> Obj {
    Obj::Chan(ch)
}

#[inline]
pub fn extract_chan(obj: &Obj) -> Option<Arc<ChannelState>> {
    match obj.resolved() {
        Obj::Chan(ch) => Some(Arc::clone(ch)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn try_recv_stream_and_waker_lifecycle() {
        let ch = Arc::new(ChannelState::new(1));
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        ch.set_waker(Some(Arc::new(move || {
            wakes_cb.fetch_add(1, Ordering::SeqCst);
        })));

        assert!(matches!(ch.try_recv_stream(), ChanTryRecv::Empty));
        assert!(ch.try_send(Obj::str("first")));
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!ch.try_send(Obj::str("full")));
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        // Blocked bounded producer wakes up with false when closed.
        let ch_prod = Arc::clone(&ch);
        let handle = std::thread::spawn(move || ch_prod.send(Obj::str("blocked")));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        match ch.try_recv_stream() {
            ChanTryRecv::Item(Obj::Str(s)) => assert_eq!(s.as_str(), "first"),
            _ => panic!("expected first item"),
        }
        assert!(handle.join().unwrap());
        assert_eq!(wakes.load(Ordering::SeqCst), 2);
        match ch.try_recv_stream() {
            ChanTryRecv::Item(Obj::Str(s)) => assert_eq!(s.as_str(), "blocked"),
            _ => panic!("expected blocked item"),
        }
        assert!(matches!(ch.try_recv_stream(), ChanTryRecv::Empty));

        // Blocking send when full -> close wakes producer cleanly and returns false.
        assert!(ch.try_send(Obj::str("fill")));
        assert_eq!(wakes.load(Ordering::SeqCst), 3);
        let ch_prod2 = Arc::clone(&ch);
        let handle2 = std::thread::spawn(move || ch_prod2.send(Obj::str("dropped")));
        std::thread::sleep(Duration::from_millis(20));
        ch.close();
        assert_eq!(wakes.load(Ordering::SeqCst), 4);
        assert!(!handle2.join().unwrap());

        match ch.try_recv_stream() {
            ChanTryRecv::Item(Obj::Str(s)) => assert_eq!(s.as_str(), "fill"),
            _ => panic!("expected fill item before Closed"),
        }
        assert!(matches!(ch.try_recv_stream(), ChanTryRecv::Closed));

        ch.clear_waker();
        ch.close();
        assert_eq!(wakes.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn fail_closes_channel_with_error_and_wakes_waiters() {
        let ch = Arc::new(ChannelState::new(1));
        assert!(ch.error().is_none());
        assert!(ch.try_send(Obj::str("item")));
        let ch_prod = Arc::clone(&ch);
        let prod = std::thread::spawn(move || ch_prod.send(Obj::str("dropped")));
        std::thread::sleep(Duration::from_millis(15));

        assert!(ch.fail(Obj::str("boom")));
        assert!(!ch.fail(Obj::str("ignored")));
        assert!(ch.is_closed());
        assert!(!prod.join().unwrap());
        assert_eq!(ch.error(), Some(Obj::str("boom")));

        match ch.try_recv_stream() {
            ChanTryRecv::Item(Obj::Str(s)) => assert_eq!(s.as_str(), "item"),
            _ => panic!("expected queued item before fail"),
        }
        assert!(matches!(ch.try_recv_stream(), ChanTryRecv::Closed));
    }

    #[test]
    fn dropped_channel_releases_state_and_queued_items() {
        let ch = open_channel_arc(4);
        assert!(ch.try_send(Obj::str("queued")));
        let weak = Arc::downgrade(&ch);
        let handle = make_chan_handle(ch);
        assert!(weak.upgrade().is_some());
        assert!(extract_chan(&handle).is_some());
        drop(handle);
        assert!(weak.upgrade().is_none());
    }
}
