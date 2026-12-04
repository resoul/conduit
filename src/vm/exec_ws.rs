use crate::native::ws::{
    WS_CLOSE, WS_CONNECT, WS_IS_CLOSED, WS_MSG_IS_BINARY, WS_MSG_IS_TEXT, WS_PATH, WS_PING,
    WS_PROTOCOL, WS_RECV, WS_RECV_TIMEOUT, WS_SEND_BYTES, WS_SEND_TEXT, WS_SET_LIMITS,
    WsConnState, get_ws_conn, msg_is_binary, msg_is_text, ws_connect_checked, ws_protocol_obj,
};
use crate::vm::exec_cold::err_msg;
use crate::vm::value::{MapKey, MapVal, Obj, SCHEMA_WS_CONN};
use crate::vm::{RuntimeError, Vm};

impl Vm {
    fn extract_ws_conn(&self, obj: &Obj, ctx: &str) -> Result<std::sync::Arc<WsConnState>, RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg(&format!("Expected ws.WsConn in {}", ctx)));
        };
        if rec.schema_id != SCHEMA_WS_CONN {
            return Err(err_msg(&format!("Expected ws.WsConn in {}", ctx)));
        }
        get_ws_conn(rec.get_scalar(0))
            .ok_or_else(|| err_msg(&format!("Invalid ws.WsConn handle in {}", ctx)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_ws_op(
        &mut self,
        s_base: usize,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            WS_CONNECT => {
                let url = self.sys_str(o_base, b, "ws.connect()")?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed options in ws.connect()"));
                };
                let deny_private = packed.scalar_len > 0 && packed.get_scalar(0) != 0;
                let mut headers = Vec::new();
                if packed.obj_len > 0
                    && let Obj::Map(map) = packed.get_obj(0)
                {
                    for (k, v) in map.entries.iter() {
                        if let (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs))) = (k, v) {
                            headers.push((ks.as_str().to_string(), vs.as_str().to_string()));
                        }
                    }
                }
                self.objs[o_base + a as usize] = ws_connect_checked(
                    url.as_str(),
                    &headers,
                    deny_private,
                    0,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
            }
            WS_SEND_TEXT => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.send_text()")?;
                let text = self.sys_str(o_base, c, "WsConn.send_text()")?;
                self.objs[o_base + a as usize] = match conn.send_text(text.as_str()) {
                    Ok(()) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_SEND_BYTES => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.send_bytes()")?;
                let Obj::Bytes(bytes) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("WsConn.send_bytes() expects Bytes"));
                };
                self.objs[o_base + a as usize] = match conn.send_bytes(bytes.as_slice()) {
                    Ok(()) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_RECV => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.recv()")?;
                self.objs[o_base + a as usize] = match conn.recv(None) {
                    Ok(Some(msg)) => msg,
                    Ok(None) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_RECV_TIMEOUT => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.recv_timeout()")?;
                let timeout_ms = self.scalars[s_base + c as usize] as i64;
                self.objs[o_base + a as usize] = match conn.recv(Some(timeout_ms)) {
                    Ok(Some(msg)) => msg,
                    Ok(None) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_PING => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.ping()")?;
                let payload = match &self.objs[o_base + c as usize] {
                    Obj::Empty => &[][..],
                    Obj::Bytes(bytes) => bytes.as_slice(),
                    _ => return Err(err_msg("WsConn.ping() expects optional Bytes")),
                };
                self.objs[o_base + a as usize] = match conn.ping(payload) {
                    Ok(()) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_CLOSE => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.close()")?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed close args in WsConn.close()"));
                };
                let raw_code = packed.get_scalar(0) as i64;
                let code = if packed.get_scalar(1) != 0 {
                    Some(raw_code)
                } else {
                    None
                };
                let reason = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str(),
                    Obj::Empty => "",
                    _ => return Err(err_msg("WsConn.close() reason must be String")),
                };
                self.objs[o_base + a as usize] = match conn.close(code, reason) {
                    Ok(()) => Obj::Empty,
                    Err(e) => e.into_obj(),
                };
            }
            WS_IS_CLOSED => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.is_closed()")?;
                self.scalars[s_base + a as usize] = u64::from(conn.is_closed());
            }
            WS_PATH => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.path()")?;
                self.objs[o_base + a as usize] = Obj::str(conn.path.as_ref());
            }
            WS_PROTOCOL => {
                let conn = self.extract_ws_conn(&self.objs[o_base + b as usize], "WsConn.protocol()")?;
                self.objs[o_base + a as usize] = ws_protocol_obj(&conn);
            }
            WS_SET_LIMITS => {
                let conn = self.extract_ws_conn(&self.objs[o_base + a as usize], "WsConn.set_limits()")?;
                let mf = self.scalars[s_base + b as usize] as i64;
                let mm = self.scalars[s_base + c as usize] as i64;
                conn.set_limits(
                    if mf <= 0 { 0 } else { mf as usize },
                    if mm <= 0 { 0 } else { mm as usize },
                );
            }
            WS_MSG_IS_TEXT => {
                let flag = msg_is_text(&self.objs[o_base + b as usize])
                    .ok_or_else(|| err_msg("Expected ws.WsMessage in WsMessage.is_text()"))?;
                self.scalars[s_base + a as usize] = u64::from(flag);
            }
            WS_MSG_IS_BINARY => {
                let flag = msg_is_binary(&self.objs[o_base + b as usize])
                    .ok_or_else(|| err_msg("Expected ws.WsMessage in WsMessage.is_binary()"))?;
                self.scalars[s_base + a as usize] = u64::from(flag);
            }
            _ => return Err(err_msg(&format!("Unknown cdt.ws sub-op {}", aux))),
        }
        Ok(())
    }
}
