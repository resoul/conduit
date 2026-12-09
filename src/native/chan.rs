use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::vm::value::{Obj, SCHEMA_CHAN_HANDLE, StructData};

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
    waker: Option<StreamWaker>,
}

/// Thread-safe bounded or unbounded FIFO channel shared across `spawn` and HTTP worker threads.
pub struct ChannelState {
    inner: Mutex<ChanInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl ChannelState {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(ChanInner {
                queue: VecDeque::with_capacity(capacity.min(256)),
                capacity,
                closed: false,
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
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            while !guard.closed && guard.capacity > 0 && guard.queue.len() >= guard.capacity {
                guard = self.not_full.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            if guard.closed {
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

fn chan_registry() -> &'static Mutex<Vec<Arc<ChannelState>>> {
    static CHANNELS: OnceLock<Mutex<Vec<Arc<ChannelState>>>> = OnceLock::new();
    CHANNELS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn open_channel_arc(capacity: i64) -> (u64, Arc<ChannelState>) {
    let cap = if capacity <= 0 { 0 } else { capacity as usize };
    let ch = Arc::new(ChannelState::new(cap));
    let mut reg = chan_registry().lock().unwrap_or_else(|e| e.into_inner());
    let id = reg.len() as u64;
    reg.push(Arc::clone(&ch));
    (id, ch)
}

pub fn open_channel(capacity: i64) -> u64 {
    open_channel_arc(capacity).0
}

pub fn get_channel(id: u64) -> Option<Arc<ChannelState>> {
    let reg = chan_registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.get(id as usize).cloned()
}

#[inline]
pub fn make_chan_handle(id: u64) -> Obj {
    let mut s = StructData::new(SCHEMA_CHAN_HANDLE, 1, 0);
    s.inline_scalars[0] = id;
    Obj::Record(Arc::new(s))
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
}
