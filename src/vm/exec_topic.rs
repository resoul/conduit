use std::sync::Arc;

use crate::ir::Module;
use crate::native::chan::{make_chan_handle, open_channel_arc};
use crate::native::topic::{
    TOPIC_DROP, TOPIC_JOIN, TOPIC_LEAVE, TOPIC_NAME, TOPIC_OPEN, TOPIC_PUBLISH, TOPIC_SUBSCRIBE,
    TOPIC_SUBSCRIBERS, TOPIC_TRY_OPEN, TopicState, drop_topic, get_topic, make_topic_error,
    make_topic_handle, open_topic,
};
use crate::native::ws::get_ws_conn;
use crate::vm::exec_cold::err_msg;
use crate::vm::value::{Obj, SCHEMA_TOPIC_HANDLE, SCHEMA_WS_CONN};
use crate::vm::{RuntimeError, Vm};

impl Vm {
    fn extract_topic_opt(
        &self,
        o_base: usize,
        reg: u16,
        ctx: &str,
    ) -> Result<Option<Arc<TopicState>>, RuntimeError> {
        let Obj::Record(rec) = &self.objs[o_base + reg as usize] else {
            return Err(err_msg(&format!("Expected Topic in {}", ctx)));
        };
        if rec.schema_id != SCHEMA_TOPIC_HANDLE {
            return Err(err_msg(&format!("Expected Topic in {}", ctx)));
        }
        Ok(get_topic(rec.get_scalar(0)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_topic_op(
        &mut self,
        module: &Module,
        s_base: usize,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            TOPIC_OPEN | TOPIC_TRY_OPEN => {
                let name = self.sys_str(o_base, b, "topic.open()")?;
                let type_tag = self.sys_str(o_base, c, "topic.open()")?;
                match open_topic(name.as_str(), type_tag.as_str()) {
                    Ok(handle) => {
                        self.objs[o_base + a as usize] = make_topic_handle(handle);
                    }
                    Err((kind, msg)) => {
                        if aux == TOPIC_OPEN {
                            return Err(err_msg(&msg));
                        }
                        self.objs[o_base + a as usize] = make_topic_error(kind, msg);
                    }
                }
            }
            TOPIC_DROP => {
                let name = self.sys_str(o_base, b, "topic.drop()")?;
                self.scalars[s_base + a as usize] = u64::from(drop_topic(name.as_str()));
            }
            TOPIC_PUBLISH => {
                let topic = self.extract_topic_opt(o_base, b, "Topic.publish()")?;
                let count = if let Some(t) = topic {
                    let val = &self.objs[o_base + c as usize];
                    t.publish(val, &module.struct_schemas)
                        .map_err(|msg| err_msg(&format!("Topic.publish(): {}", msg)))?
                } else {
                    0
                };
                self.scalars[s_base + a as usize] = count as u64;
            }
            TOPIC_SUBSCRIBE => {
                let cap = self.scalars[s_base + c as usize] as i64;
                let chan_id = if let Some(t) = self.extract_topic_opt(o_base, b, "Topic.subscribe()")? {
                    t.subscribe(cap)
                } else {
                    let (id, ch) = open_channel_arc(cap.max(1));
                    ch.close();
                    id
                };
                self.objs[o_base + a as usize] = make_chan_handle(chan_id);
            }
            TOPIC_JOIN => {
                let topic = self.extract_topic_opt(o_base, b, "Topic.join()")?;
                let Obj::Record(ws_rec) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected ws.WsConn in Topic.join()"));
                };
                if ws_rec.schema_id != SCHEMA_WS_CONN {
                    return Err(err_msg("Expected ws.WsConn in Topic.join()"));
                }
                let ws_id = ws_rec.get_scalar(0);
                let conn = get_ws_conn(ws_id)
                    .ok_or_else(|| err_msg("Invalid ws.WsConn handle in Topic.join()"))?;
                let queues = conn.server_queues().ok_or_else(|| {
                    err_msg("Topic.join() requires a server WebSocket connection")
                })?;
                if let Some(t) = topic {
                    t.join_ws(ws_id, Arc::clone(queues));
                }
            }
            TOPIC_LEAVE => {
                let topic = self.extract_topic_opt(o_base, b, "Topic.leave()")?;
                let Obj::Record(ws_rec) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected ws.WsConn in Topic.leave()"));
                };
                if ws_rec.schema_id != SCHEMA_WS_CONN {
                    return Err(err_msg("Expected ws.WsConn in Topic.leave()"));
                }
                let ws_id = ws_rec.get_scalar(0);
                let removed = topic.is_some_and(|t| t.leave_ws(ws_id));
                self.scalars[s_base + a as usize] = u64::from(removed);
            }
            TOPIC_SUBSCRIBERS => {
                let count = self
                    .extract_topic_opt(o_base, b, "Topic.subscribers()")?
                    .map_or(0, |t| t.subscribers());
                self.scalars[s_base + a as usize] = count as u64;
            }
            TOPIC_NAME => {
                let name = self
                    .extract_topic_opt(o_base, b, "Topic.name()")?
                    .map(|t| t.name().to_string())
                    .unwrap_or_default();
                self.objs[o_base + a as usize] = Obj::str(name);
            }
            _ => return Err(err_msg(&format!("Unknown cdt.topic op {}", aux))),
        }
        Ok(())
    }
}
