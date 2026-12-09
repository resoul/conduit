use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::native::StructSchema;
use crate::native::chan::{ChannelState, open_channel_arc};
use crate::native::json_encode::encode_json_obj;
use crate::native::ws::{OP_BINARY, OP_TEXT, ServerWsQueues, encode_ws_frame};
use crate::vm::value::{
    FxBuildHasher, Obj, SCHEMA_HTTP_SSE_EVENT, SCHEMA_TOPIC_ERROR, SCHEMA_TOPIC_HANDLE, StructData,
};

pub const TOPIC_OPEN: u8 = 0;
pub const TOPIC_TRY_OPEN: u8 = 1;
pub const TOPIC_DROP: u8 = 2;
pub const TOPIC_PUBLISH: u8 = 3;
pub const TOPIC_SUBSCRIBE: u8 = 4;
pub const TOPIC_JOIN: u8 = 5;
pub const TOPIC_LEAVE: u8 = 6;
pub const TOPIC_SUBSCRIBERS: u8 = 7;
pub const TOPIC_NAME: u8 = 8;

pub const DEFAULT_TOPIC_SUB_CAPACITY: i64 = 64;

#[inline]
pub fn make_topic_handle(id: u64) -> Obj {
    let mut s = StructData::new(SCHEMA_TOPIC_HANDLE, 1, 0);
    s.inline_scalars[0] = id;
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_topic_error(kind: &str, message: impl Into<String>) -> Obj {
    let mut s = StructData::new(SCHEMA_TOPIC_ERROR, 0, 2);
    s.inline_objs[0] = Obj::str(kind);
    s.inline_objs[1] = Obj::str(message);
    Obj::Record(Arc::new(s))
}

struct WsSub {
    ws_id: u64,
    queues: Arc<ServerWsQueues>,
}

struct TopicInner {
    closed: bool,
    chan_subs: Vec<Arc<ChannelState>>,
    ws_subs: Vec<WsSub>,
}

/// Thread-safe in-process Pub/Sub topic bridging `Chan<T>` and server `WsConn` subscribers.
pub struct TopicState {
    name: Box<str>,
    type_tag: Box<str>,
    inner: Mutex<TopicInner>,
}

impl TopicState {
    fn new(name: &str, type_tag: &str) -> Self {
        Self {
            name: name.into(),
            type_tag: type_tag.into(),
            inner: Mutex::new(TopicInner {
                closed: false,
                chan_subs: Vec::new(),
                ws_subs: Vec::new(),
            }),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn subscribe(&self, capacity: i64) -> u64 {
        let cap = if capacity <= 0 {
            DEFAULT_TOPIC_SUB_CAPACITY
        } else {
            capacity
        };
        let (id, ch) = open_channel_arc(cap);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            drop(inner);
            ch.close();
            return id;
        }
        inner.chan_subs.retain(|c| !c.is_closed());
        inner.chan_subs.push(ch);
        id
    }

    pub fn join_ws(&self, ws_id: u64, queues: Arc<ServerWsQueues>) {
        if queues.is_closed() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return;
        }
        inner.ws_subs.retain(|sub| !sub.queues.is_closed());
        if !inner.ws_subs.iter().any(|sub| sub.ws_id == ws_id) {
            inner.ws_subs.push(WsSub { ws_id, queues });
        }
    }

    pub fn leave_ws(&self, ws_id: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = inner.ws_subs.len();
        inner.ws_subs.retain(|sub| sub.ws_id != ws_id && !sub.queues.is_closed());
        inner.ws_subs.len() < before
    }

    pub fn subscribers(&self) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.chan_subs.retain(|c| !c.is_closed());
        inner.ws_subs.retain(|sub| !sub.queues.is_closed());
        inner.chan_subs.len() + inner.ws_subs.len()
    }

    /// Non-blocking broadcast to all subscribers; evicts closed or slow consumers immediately.
    pub fn publish(&self, val: &Obj, schemas: &[StructSchema]) -> Result<usize, String> {
        let mut delivered = 0usize;
        let mut evicted_chans: Vec<Arc<ChannelState>> = Vec::new();
        let mut encode_err: Option<String> = None;

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed {
                return Ok(0);
            }

            // 1. Broadcast to `Chan<T>` subscribers without blocking.
            let mut chan_idx = 0usize;
            while chan_idx < inner.chan_subs.len() {
                let sent = inner.chan_subs[chan_idx].try_send(val.clone());
                if sent {
                    delivered += 1;
                    chan_idx += 1;
                } else {
                    let evicted = inner.chan_subs.swap_remove(chan_idx);
                    evicted_chans.push(evicted);
                }
            }

            // 2. Broadcast directly to joined server `WsConn` outbound queues.
            if !inner.ws_subs.is_empty() {
                match encode_ws_broadcast_frame(val, schemas) {
                    Ok(frame) => {
                        let mut ws_idx = 0usize;
                        while ws_idx < inner.ws_subs.len() {
                            if inner.ws_subs[ws_idx].queues.is_closed() {
                                inner.ws_subs.swap_remove(ws_idx);
                                continue;
                            }
                            if inner.ws_subs[ws_idx]
                                .queues
                                .enqueue_outbound(frame.clone(), false)
                                .is_ok()
                            {
                                delivered += 1;
                                ws_idx += 1;
                            } else {
                                inner.ws_subs.swap_remove(ws_idx);
                            }
                        }
                    }
                    Err(err) => {
                        inner.ws_subs.retain(|sub| !sub.queues.is_closed());
                        if !inner.ws_subs.is_empty() {
                            encode_err = Some(err);
                        }
                    }
                }
            }
        }

        for ch in evicted_chans {
            ch.close();
        }

        if let Some(err) = encode_err {
            return Err(err);
        }
        Ok(delivered)
    }

    fn close(&self) {
        let chans = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.closed = true;
            inner.ws_subs.clear();
            std::mem::take(&mut inner.chan_subs)
        };
        for ch in chans {
            ch.close();
        }
    }
}

fn encode_ws_broadcast_frame(val: &Obj, schemas: &[StructSchema]) -> Result<Vec<u8>, String> {
    match val.resolved() {
        Obj::Str(s) => Ok(encode_ws_frame(OP_TEXT, s.as_bytes(), None)),
        Obj::Bytes(b) => Ok(encode_ws_frame(OP_BINARY, b.as_slice(), None)),
        Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_SSE_EVENT => {
            let data = match rec.get_obj(2) {
                Obj::Str(s) => s.as_bytes(),
                _ => b"",
            };
            Ok(encode_ws_frame(OP_TEXT, data, None))
        }
        other => {
            let json = encode_json_obj(other, schemas).map_err(|e| e.message)?;
            Ok(encode_ws_frame(OP_TEXT, json.as_bytes(), None))
        }
    }
}

struct TopicSlot {
    generation: u32,
    topic: Option<Arc<TopicState>>,
}

struct TopicHub {
    slots: Vec<TopicSlot>,
    by_name: HashMap<String, usize, FxBuildHasher>,
    free: Vec<usize>,
}

impl TopicHub {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            by_name: HashMap::with_hasher(FxBuildHasher),
            free: Vec::new(),
        }
    }
}

fn topic_hub() -> &'static Mutex<TopicHub> {
    static HUB: OnceLock<Mutex<TopicHub>> = OnceLock::new();
    HUB.get_or_init(|| Mutex::new(TopicHub::new()))
}

#[inline]
fn pack_topic_handle(generation: u32, idx: usize) -> u64 {
    (u64::from(generation) << 32) | (idx as u64 & 0xFFFF_FFFF)
}

#[inline]
fn unpack_topic_handle(handle: u64) -> (u32, usize) {
    ((handle >> 32) as u32, (handle & 0xFFFF_FFFF) as usize)
}

pub fn open_topic(name: &str, type_tag: &str) -> Result<u64, (&'static str, String)> {
    if name.is_empty() {
        return Err(("invalid_name", "Topic name cannot be empty".to_string()));
    }
    let mut hub = topic_hub().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&idx) = hub.by_name.get(name) {
        let slot = &hub.slots[idx];
        if let Some(existing) = &slot.topic {
            if existing.type_tag.as_ref() != type_tag {
                return Err((
                    "type_mismatch",
                    format!(
                        "Topic '{}' already exists with type '{}', cannot open as '{}'",
                        name, existing.type_tag, type_tag
                    ),
                ));
            }
            return Ok(pack_topic_handle(slot.generation, idx));
        }
    }

    let topic = Arc::new(TopicState::new(name, type_tag));
    let (idx, generation) = if let Some(free_idx) = hub.free.pop() {
        let generation = hub.slots[free_idx].generation;
        hub.slots[free_idx].topic = Some(topic);
        (free_idx, generation)
    } else {
        let idx = hub.slots.len();
        let generation = 1u32;
        hub.slots.push(TopicSlot {
            generation,
            topic: Some(topic),
        });
        (idx, generation)
    };
    hub.by_name.insert(name.to_string(), idx);
    Ok(pack_topic_handle(generation, idx))
}

pub fn get_topic(handle: u64) -> Option<Arc<TopicState>> {
    let (generation, idx) = unpack_topic_handle(handle);
    if generation == 0 {
        return None;
    }
    let hub = topic_hub().lock().unwrap_or_else(|e| e.into_inner());
    let slot = hub.slots.get(idx)?;
    if slot.generation != generation {
        return None;
    }
    slot.topic.clone()
}

pub fn drop_topic(name: &str) -> bool {
    let topic = {
        let mut hub = topic_hub().lock().unwrap_or_else(|e| e.into_inner());
        let Some(idx) = hub.by_name.remove(name) else {
            return false;
        };
        let topic = hub.slots[idx].topic.take();
        hub.slots[idx].generation = hub.slots[idx].generation.wrapping_add(1).max(1);
        hub.free.push(idx);
        topic
    };
    if let Some(t) = topic {
        t.close();
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::chan::get_channel;
    use crate::native::ws::{WsDecodedFrame, WsFrameDecoder, WsConnState};
    use crate::vm::CancelToken;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn room_isolation_type_check_and_generational_drop() {
        let a_name = "unit_room_alpha_044";
        let b_name = "unit_room_beta_044";
        let _ = drop_topic(a_name);
        let _ = drop_topic(b_name);

        let ha = open_topic(a_name, "String").unwrap();
        let ha_again = open_topic(a_name, "String").unwrap();
        assert_eq!(ha, ha_again);

        let hb = open_topic(b_name, "String").unwrap();
        assert_ne!(ha, hb);

        let err = open_topic(a_name, "Int").unwrap_err();
        assert_eq!(err.0, "type_mismatch");

        let ta = get_topic(ha).unwrap();
        let tb = get_topic(hb).unwrap();
        let ch_a = get_channel(ta.subscribe(8)).unwrap();
        let ch_b = get_channel(tb.subscribe(8)).unwrap();

        assert_eq!(ta.publish(&Obj::str("hello-alpha"), &[]).unwrap(), 1);
        assert_eq!(ch_a.try_recv().unwrap().format_obj(), "hello-alpha");
        assert!(ch_b.try_recv().is_none());

        assert!(drop_topic(a_name));
        assert!(!drop_topic(a_name));
        assert!(get_topic(ha).is_none(), "stale handle must fail lookup after drop");
        assert!(ch_a.is_closed(), "drop_topic must close subscriber channels");

        // Re-opening same name with a different type succeeds and yields a fresh generation handle.
        let ha_int = open_topic(a_name, "Int").unwrap();
        assert_ne!(ha_int, ha);
        assert!(get_topic(ha).is_none());
        let ta_int = get_topic(ha_int).unwrap();
        let ch_int = get_channel(ta_int.subscribe(4)).unwrap();
        assert_eq!(ta_int.publish(&Obj::boxed_int(99), &[]).unwrap(), 1);
        assert_eq!(ch_int.try_recv().unwrap().format_obj(), "99");

        let _ = drop_topic(a_name);
        let _ = drop_topic(b_name);
    }

    #[test]
    fn slow_and_closed_subscribers_are_evicted_without_blocking() {
        let name = "unit_slow_eviction_044";
        let _ = drop_topic(name);
        let h = open_topic(name, "String").unwrap();
        let t = get_topic(h).unwrap();

        // Bounded slow consumer (capacity 2) and healthy consumer (capacity 16).
        let slow_ch = get_channel(t.subscribe(2)).unwrap();
        let fast_ch = get_channel(t.subscribe(16)).unwrap();

        // Closed WS subscriber and healthy WS subscriber.
        let (ws_closed_id, ws_closed) =
            WsConnState::open_server("/ws".into(), None, 65536, 65536, CancelToken::new());
        let (ws_open_id, ws_open) =
            WsConnState::open_server("/ws".into(), None, 65536, 65536, CancelToken::new());
        t.join_ws(ws_closed_id, Arc::clone(ws_closed.server_queues().unwrap()));
        t.join_ws(ws_open_id, Arc::clone(ws_open.server_queues().unwrap()));
        // Duplicate join is deduplicated.
        t.join_ws(ws_open_id, Arc::clone(ws_open.server_queues().unwrap()));
        assert_eq!(t.subscribers(), 4);

        ws_closed.mark_closed();

        // m1, m2 fit in slow_ch; ws_closed is pruned cleanly on first publish.
        assert_eq!(t.publish(&Obj::str("m1"), &[]).unwrap(), 3);
        assert_eq!(t.publish(&Obj::str("m2"), &[]).unwrap(), 3);
        assert_eq!(t.subscribers(), 3);

        // m3 overflows slow_ch -> slow_ch is immediately evicted and closed, fast_ch & ws_open receive m3.
        assert_eq!(t.publish(&Obj::str("m3"), &[]).unwrap(), 2);
        assert_eq!(t.subscribers(), 2);
        assert!(slow_ch.is_closed());
        assert_eq!(slow_ch.try_recv().unwrap().format_obj(), "m1");
        assert_eq!(slow_ch.try_recv().unwrap().format_obj(), "m2");
        assert!(slow_ch.try_recv().is_none());

        // fast_ch received all 3 messages.
        assert_eq!(fast_ch.try_recv().unwrap().format_obj(), "m1");
        assert_eq!(fast_ch.try_recv().unwrap().format_obj(), "m2");
        assert_eq!(fast_ch.try_recv().unwrap().format_obj(), "m3");

        // ws_open queued all 3 text frames.
        let q = ws_open.server_queues().unwrap();
        let mut dec = WsFrameDecoder::new(false, 65536, 65536);
        let mut received = Vec::new();
        while let Some(act) = q.pop_outbound() {
            dec.feed(&act.bytes);
            if let Some(WsDecodedFrame::Text(txt)) = dec.next_frame().unwrap() {
                received.push(txt);
            }
        }
        assert_eq!(received, vec!["m1", "m2", "m3"]);

        assert!(t.leave_ws(ws_open_id));
        assert!(!t.leave_ws(ws_open_id));
        assert_eq!(t.subscribers(), 1);

        let _ = drop_topic(name);
    }

    #[test]
    fn concurrent_publish_and_subscribe_stress() {
        let name = "unit_concurrent_pubsub_044";
        let _ = drop_topic(name);
        let h = open_topic(name, "Int").unwrap();
        let t = get_topic(h).unwrap();

        let n_subs = 4;
        let n_pubs = 4;
        let msgs_per_pub = 200;
        let expected_per_sub = n_pubs * msgs_per_pub;

        let mut sub_handles = Vec::new();
        let total_received = Arc::new(AtomicUsize::new(0));
        for _ in 0..n_subs {
            let ch = get_channel(t.subscribe(1024)).unwrap();
            let tot = Arc::clone(&total_received);
            sub_handles.push(std::thread::spawn(move || {
                let mut count = 0usize;
                while ch.recv().is_some() {
                    count += 1;
                }
                tot.fetch_add(count, Ordering::Relaxed);
                count
            }));
        }

        let mut pub_handles = Vec::new();
        for p in 0..n_pubs {
            let t_cl = Arc::clone(&t);
            pub_handles.push(std::thread::spawn(move || {
                for i in 0..msgs_per_pub {
                    let v = (p * msgs_per_pub + i) as i64;
                    assert_eq!(t_cl.publish(&Obj::boxed_int(v), &[]).unwrap(), n_subs);
                }
            }));
        }

        for p in pub_handles {
            p.join().unwrap();
        }
        assert!(drop_topic(name));
        for s in sub_handles {
            assert_eq!(s.join().unwrap(), expected_per_sub);
        }
        assert_eq!(total_received.load(Ordering::Relaxed), n_subs * expected_per_sub);
    }
}
