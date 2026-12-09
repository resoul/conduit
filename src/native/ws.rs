//! RFC 6455 WebSocket handshake, frame codec, `cdt.ws` client (`ws://` / `wss://`),
//! and shared server-side queues driven by `http_reactor` (or blocking fallback).

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::native::crypto::{
    constant_time_eq, decode_base64_bytes, encode_base64, fill_random_bytes, sha1_bytes,
};
use crate::native::http::{
    header_key, is_private_or_special_ip, is_valid_header_name, is_valid_header_value, reason_phrase,
};
use crate::native::tls::{TlsConfig, TlsStream, TlsVersion, Transport, VerifyMode};
use crate::vm::Permissions;
use crate::vm::value::{
    FxBuildHasher, MapKey, MapVal, Obj, OrderedMap, SCHEMA_WS_CONN, SCHEMA_WS_ERROR,
    SCHEMA_WS_MESSAGE, StructData,
};

pub const WS_CONNECT: u8 = 0;
pub const WS_SEND_TEXT: u8 = 1;
pub const WS_SEND_BYTES: u8 = 2;
pub const WS_RECV: u8 = 3;
pub const WS_RECV_TIMEOUT: u8 = 4;
pub const WS_PING: u8 = 5;
pub const WS_CLOSE: u8 = 6;
pub const WS_IS_CLOSED: u8 = 7;
pub const WS_PATH: u8 = 8;
pub const WS_PROTOCOL: u8 = 9;
pub const WS_SET_LIMITS: u8 = 10;
pub const WS_MSG_IS_TEXT: u8 = 11;
pub const WS_MSG_IS_BINARY: u8 = 12;
pub const WS_SEND_JSON: u8 = 13;
pub const WS_RECV_JSON: u8 = 14;
pub const WS_RECV_JSON_TIMEOUT: u8 = 15;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const HARD_MAX_WS_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_WS_INBOUND_QUEUE: usize = 256;
pub const MAX_WS_OUTBOUND_FRAMES: usize = 256;
pub const MAX_WS_OUTBOUND_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_WS_CONNECT_TIMEOUT_MS: u64 = 10_000;
const MAX_HANDSHAKE_HEAD_BYTES: usize = 32 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

type ReactorWakeCb = Arc<dyn Fn() + Send + Sync>;

#[inline]
pub fn make_ws_error(kind: &str, message: impl Into<String>) -> Obj {
    let mut s = StructData::new(SCHEMA_WS_ERROR, 0, 2);
    s.set_obj(0, Obj::str(kind));
    s.set_obj(1, Obj::str(message.into()));
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_ws_text_message(text: String) -> Obj {
    let mut s = StructData::new(SCHEMA_WS_MESSAGE, 0, 3);
    s.set_obj(0, Obj::str("text"));
    s.set_obj(1, Obj::str(text));
    s.set_obj(2, Obj::Bytes(Arc::new(Vec::new())));
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_ws_binary_message(data: Vec<u8>) -> Obj {
    let mut s = StructData::new(SCHEMA_WS_MESSAGE, 0, 3);
    s.set_obj(0, Obj::str("binary"));
    s.set_obj(1, Obj::str(""));
    s.set_obj(2, Obj::Bytes(Arc::new(data)));
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_ws_conn_obj(id: u64) -> Obj {
    let mut s = StructData::new(SCHEMA_WS_CONN, 1, 0);
    s.set_scalar(0, id);
    Obj::Record(Arc::new(s))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsErr {
    pub kind: &'static str,
    pub message: String,
}

impl WsErr {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn into_obj(self) -> Obj {
        make_ws_error(self.kind, self.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsProtoError {
    pub close_code: u16,
    pub message: String,
}

impl WsProtoError {
    fn new(close_code: u16, message: impl Into<String>) -> Self {
        Self {
            close_code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsDecodedFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>, String),
}

// ── Handshake Helpers ────────────────────────────────────────────────────────

pub fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1_bytes(&input);
    encode_base64(&digest)
}

#[inline]
fn header_contains_token(value: &str, token_lower: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token_lower))
}

#[inline]
pub fn is_ws_upgrade_request(
    method: &str,
    upgrade_hdr: Option<&str>,
    connection_hdr: Option<&str>,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let has_upgrade = upgrade_hdr.is_some_and(|v| header_contains_token(v, "websocket"));
    let has_conn = connection_hdr.is_some_and(|v| header_contains_token(v, "upgrade"));
    has_upgrade && has_conn
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsUpgradeAccepted {
    pub accept: String,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsUpgradeRejected {
    pub status: i64,
    pub body: &'static str,
    pub extra_header: Option<(&'static str, &'static str)>,
}

#[allow(clippy::too_many_arguments)]
pub fn validate_ws_upgrade_headers(
    method: &str,
    upgrade_hdr: Option<&str>,
    connection_hdr: Option<&str>,
    version_hdr: Option<&str>,
    key_hdr: Option<&str>,
    origin_hdr: Option<&str>,
    protocol_hdr: Option<&str>,
    expected_origin: Option<&str>,
    supported_protocols: &[String],
) -> Result<WsUpgradeAccepted, WsUpgradeRejected> {
    if !method.eq_ignore_ascii_case("GET") {
        return Err(WsUpgradeRejected {
            status: 405,
            body: "Method Not Allowed",
            extra_header: None,
        });
    }
    let Some(up) = upgrade_hdr else {
        return Err(WsUpgradeRejected {
            status: 426,
            body: "Upgrade Required",
            extra_header: Some(("Upgrade", "websocket")),
        });
    };
    if !header_contains_token(up, "websocket") {
        return Err(WsUpgradeRejected {
            status: 400,
            body: "Invalid Upgrade header",
            extra_header: None,
        });
    }
    let Some(conn) = connection_hdr else {
        return Err(WsUpgradeRejected {
            status: 400,
            body: "Missing Connection: Upgrade",
            extra_header: None,
        });
    };
    if !header_contains_token(conn, "upgrade") {
        return Err(WsUpgradeRejected {
            status: 400,
            body: "Invalid Connection header",
            extra_header: None,
        });
    }
    match version_hdr.map(str::trim) {
        Some("13") => {}
        Some(_) => {
            return Err(WsUpgradeRejected {
                status: 426,
                body: "Unsupported WebSocket version",
                extra_header: Some(("Sec-WebSocket-Version", "13")),
            });
        }
        None => {
            return Err(WsUpgradeRejected {
                status: 400,
                body: "Missing Sec-WebSocket-Version",
                extra_header: None,
            });
        }
    }
    let Some(key_raw) = key_hdr.map(str::trim) else {
        return Err(WsUpgradeRejected {
            status: 400,
            body: "Missing Sec-WebSocket-Key",
            extra_header: None,
        });
    };
    match decode_base64_bytes(key_raw) {
        Ok(decoded) if decoded.len() == 16 => {}
        _ => {
            return Err(WsUpgradeRejected {
                status: 400,
                body: "Invalid Sec-WebSocket-Key",
                extra_header: None,
            });
        }
    }

    if let Some(exp_origin) = expected_origin {
        let exp_trimmed = exp_origin.trim();
        if !exp_trimmed.is_empty() && exp_trimmed != "*" {
            let ok = origin_hdr.is_some_and(|got| got.trim().eq_ignore_ascii_case(exp_trimmed));
            if !ok {
                return Err(WsUpgradeRejected {
                    status: 403,
                    body: "Forbidden Origin",
                    extra_header: None,
                });
            }
        }
    }

    let protocol = if !supported_protocols.is_empty() {
        protocol_hdr.and_then(|raw| {
            raw.split(',').find_map(|cand| {
                let c = cand.trim();
                if !c.is_empty()
                    && is_valid_header_value(c)
                    && supported_protocols.iter().any(|p| p == c)
                {
                    Some(c.to_string())
                } else {
                    None
                }
            })
        })
    } else {
        None
    };

    Ok(WsUpgradeAccepted {
        accept: compute_ws_accept(key_raw),
        protocol,
    })
}

pub fn build_ws_101_response(
    accept: &str,
    protocol: Option<&str>,
    extra_headers: Option<&OrderedMap>,
    extra_cookies: &[Obj],
) -> Vec<u8> {
    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ",
    );
    wire.extend_from_slice(accept.as_bytes());
    wire.extend_from_slice(b"\r\n");
    if let Some(proto) = protocol
        && !proto.is_empty()
        && is_valid_header_value(proto)
    {
        wire.extend_from_slice(b"Sec-WebSocket-Protocol: ");
        wire.extend_from_slice(proto.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if let Some(map) = extra_headers {
        let has_extra_cookies = !extra_cookies.is_empty();
        for (k, v) in map.entries.iter() {
            if let (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs))) = (k, v) {
                let k_str = ks.as_str();
                if k_str.eq_ignore_ascii_case("upgrade")
                    || k_str.eq_ignore_ascii_case("connection")
                    || k_str.eq_ignore_ascii_case("sec-websocket-accept")
                    || k_str.eq_ignore_ascii_case("sec-websocket-protocol")
                    || k_str.eq_ignore_ascii_case("content-length")
                    || k_str.eq_ignore_ascii_case("transfer-encoding")
                    || (has_extra_cookies && k_str.eq_ignore_ascii_case("set-cookie"))
                {
                    continue;
                }
                if is_valid_header_name(k_str) && is_valid_header_value(vs.as_str()) {
                    wire.extend_from_slice(k_str.as_bytes());
                    wire.extend_from_slice(b": ");
                    wire.extend_from_slice(vs.as_bytes());
                    wire.extend_from_slice(b"\r\n");
                }
            }
        }
    }
    for cookie in extra_cookies {
        if let Obj::Str(val) = cookie
            && is_valid_header_value(val.as_str())
        {
            wire.extend_from_slice(b"Set-Cookie: ");
            wire.extend_from_slice(val.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire.extend_from_slice(b"\r\n");
    wire
}

pub fn make_ws_101_preview_response(accept: &str, protocol: Option<&str>) -> Obj {
    let mut hdrs = OrderedMap::with_capacity(4);
    hdrs.set(
        MapKey::Str(header_key("upgrade")),
        MapVal::Obj(Obj::str("websocket")),
    );
    hdrs.set(
        MapKey::Str(header_key("connection")),
        MapVal::Obj(Obj::str("Upgrade")),
    );
    hdrs.set(
        MapKey::Str(header_key("sec-websocket-accept")),
        MapVal::Obj(Obj::str(accept)),
    );
    if let Some(proto) = protocol {
        hdrs.set(
            MapKey::Str(header_key("sec-websocket-protocol")),
            MapVal::Obj(Obj::str(proto)),
        );
    }
    let mut s = StructData::new(crate::vm::value::SCHEMA_HTTP_RESPONSE, 1, 2);
    s.set_scalar(0, 101);
    s.set_obj(0, Obj::str(""));
    s.set_obj(1, Obj::Map(Arc::new(hdrs)));
    Obj::Record(Arc::new(s))
}

pub fn format_ws_http_rejection(rej: &WsUpgradeRejected) -> Vec<u8> {
    let body = rej.body.as_bytes();
    let mut wire = Vec::with_capacity(192 + body.len());
    wire.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
            rej.status,
            reason_phrase(rej.status),
            body.len()
        )
        .as_bytes(),
    );
    if let Some((hk, hv)) = rej.extra_header {
        wire.extend_from_slice(hk.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(hv.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(body);
    wire
}

// ── Frame Codec (RFC 6455) ───────────────────────────────────────────────────

#[inline]
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999)
}

pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let plen = payload.len();
    let ext_len = if plen <= 125 {
        0
    } else if plen <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mask_len = if mask_key.is_some() { 4 } else { 0 };
    let mut out = Vec::with_capacity(2 + ext_len + mask_len + plen);
    out.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask_key.is_some() { 0x80u8 } else { 0u8 };
    if plen <= 125 {
        out.push(mask_bit | (plen as u8));
    } else if plen <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(plen as u64).to_be_bytes());
    }
    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        let start = out.len();
        out.extend_from_slice(payload);
        for (i, b) in out[start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

pub fn encode_ws_close_frame(
    code: Option<u16>,
    reason: &str,
    mask_key: Option<[u8; 4]>,
) -> Vec<u8> {
    let Some(c) = code else {
        return encode_ws_frame(OP_CLOSE, &[], mask_key);
    };
    let max_reason = 123usize;
    let truncated = if reason.len() <= max_reason {
        reason
    } else {
        let mut end = max_reason;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        &reason[..end]
    };
    let mut payload = Vec::with_capacity(2 + truncated.len());
    payload.extend_from_slice(&c.to_be_bytes());
    payload.extend_from_slice(truncated.as_bytes());
    encode_ws_frame(OP_CLOSE, &payload, mask_key)
}

#[inline]
fn random_mask_key() -> Result<[u8; 4], WsErr> {
    let mut key = [0u8; 4];
    fill_random_bytes(&mut key).map_err(|e| WsErr::new("crypto_error", e))?;
    Ok(key)
}

pub struct WsFrameDecoder {
    buf: Vec<u8>,
    pos: usize,
    expect_masked: bool,
    max_frame_bytes: usize,
    max_message_bytes: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl WsFrameDecoder {
    pub fn new(expect_masked: bool, max_frame_bytes: usize, max_message_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            expect_masked,
            max_frame_bytes: clamp_ws_limit(max_frame_bytes, DEFAULT_MAX_FRAME_BYTES),
            max_message_bytes: clamp_ws_limit(max_message_bytes, DEFAULT_MAX_MESSAGE_BYTES),
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    pub fn set_limits(&mut self, max_frame_bytes: usize, max_message_bytes: usize) {
        self.max_frame_bytes = clamp_ws_limit(max_frame_bytes, DEFAULT_MAX_FRAME_BYTES);
        self.max_message_bytes = clamp_ws_limit(max_message_bytes, DEFAULT_MAX_MESSAGE_BYTES);
    }

    #[inline]
    pub fn feed(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() {
            self.compact_if_needed();
            self.buf.extend_from_slice(chunk);
        }
    }

    #[inline]
    pub fn has_unconsumed(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn compact_if_needed(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            let rem = self.buf.len() - self.pos;
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
            self.pos = 0;
        }
    }

    pub fn next_frame(&mut self) -> Result<Option<WsDecodedFrame>, WsProtoError> {
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() < 2 {
                self.compact_if_needed();
                return Ok(None);
            }
            let b0 = avail[0];
            let b1 = avail[1];
            let fin = (b0 & 0x80) != 0;
            let rsv = b0 & 0x70;
            let opcode = b0 & 0x0F;
            if rsv != 0 {
                return Err(WsProtoError::new(1002, "non-zero RSV bits"));
            }
            let is_control = match opcode {
                OP_CONT | OP_TEXT | OP_BINARY => false,
                OP_CLOSE | OP_PING | OP_PONG => true,
                _ => return Err(WsProtoError::new(1002, "unknown WebSocket opcode")),
            };
            if is_control && !fin {
                return Err(WsProtoError::new(1002, "fragmented control frame"));
            }
            let masked = (b1 & 0x80) != 0;
            if masked != self.expect_masked {
                return Err(WsProtoError::new(
                    1002,
                    if self.expect_masked {
                        "client frame must be masked"
                    } else {
                        "server frame must not be masked"
                    },
                ));
            }
            let len7 = b1 & 0x7F;
            let ext_len = match len7 {
                126 => 2usize,
                127 => 8usize,
                _ => 0usize,
            };
            let mask_len = if masked { 4usize } else { 0usize };
            let hdr_len = 2 + ext_len + mask_len;
            if avail.len() < hdr_len {
                return Ok(None);
            }
            let payload_len = match len7 {
                0..=125 => len7 as usize,
                126 => {
                    let n = u16::from_be_bytes([avail[2], avail[3]]) as usize;
                    if n < 126 {
                        return Err(WsProtoError::new(1002, "non-minimal 16-bit frame length"));
                    }
                    n
                }
                _ => {
                    let raw = u64::from_be_bytes([
                        avail[2], avail[3], avail[4], avail[5], avail[6], avail[7], avail[8],
                        avail[9],
                    ]);
                    if (raw >> 63) != 0 || raw < 65536 {
                        return Err(WsProtoError::new(1002, "invalid 64-bit frame length"));
                    }
                    usize::try_from(raw)
                        .map_err(|_| WsProtoError::new(1009, "frame length exceeds usize"))?
                }
            };

            if is_control && payload_len > 125 {
                return Err(WsProtoError::new(1002, "control frame payload exceeds 125 bytes"));
            }
            if payload_len > self.max_frame_bytes {
                return Err(WsProtoError::new(1009, "WebSocket frame exceeds max_frame_bytes"));
            }
            if !is_control {
                if opcode == OP_CONT && self.frag_opcode.is_none() {
                    return Err(WsProtoError::new(1002, "unexpected continuation frame"));
                }
                if (opcode == OP_TEXT || opcode == OP_BINARY) && self.frag_opcode.is_some() {
                    return Err(WsProtoError::new(
                        1002,
                        "data frame received while fragmented message incomplete",
                    ));
                }
                let total_msg_len = self.frag_buf.len().saturating_add(payload_len);
                if total_msg_len > self.max_message_bytes {
                    return Err(WsProtoError::new(
                        1009,
                        "WebSocket message exceeds max_message_bytes",
                    ));
                }
            }

            let total_frame = hdr_len + payload_len;
            if avail.len() < total_frame {
                return Ok(None);
            }

            let mut payload = avail[hdr_len..total_frame].to_vec();
            if masked {
                let key_off = 2 + ext_len;
                let mask = [
                    avail[key_off],
                    avail[key_off + 1],
                    avail[key_off + 2],
                    avail[key_off + 3],
                ];
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            self.pos += total_frame;
            self.compact_if_needed();

            match opcode {
                OP_PING => return Ok(Some(WsDecodedFrame::Ping(payload))),
                OP_PONG => return Ok(Some(WsDecodedFrame::Pong(payload))),
                OP_CLOSE => {
                    if payload.len() == 1 {
                        return Err(WsProtoError::new(1002, "invalid 1-byte close payload"));
                    }
                    if payload.is_empty() {
                        return Ok(Some(WsDecodedFrame::Close(None, String::new())));
                    }
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    if !is_valid_close_code(code) {
                        return Err(WsProtoError::new(1002, "invalid WebSocket close status code"));
                    }
                    let reason = String::from_utf8(payload[2..].to_vec())
                        .map_err(|_| WsProtoError::new(1007, "invalid UTF-8 in close reason"))?;
                    return Ok(Some(WsDecodedFrame::Close(Some(code), reason)));
                }
                OP_TEXT | OP_BINARY => {
                    if fin {
                        if opcode == OP_TEXT {
                            let s = String::from_utf8(payload)
                                .map_err(|_| WsProtoError::new(1007, "invalid UTF-8 in text frame"))?;
                            return Ok(Some(WsDecodedFrame::Text(s)));
                        }
                        return Ok(Some(WsDecodedFrame::Binary(payload)));
                    }
                    self.frag_opcode = Some(opcode);
                    self.frag_buf = payload;
                }
                OP_CONT => {
                    self.frag_buf.extend_from_slice(&payload);
                    if fin {
                        let frag_op = self.frag_opcode.take().unwrap_or(OP_BINARY);
                        let assembled = std::mem::take(&mut self.frag_buf);
                        if frag_op == OP_TEXT {
                            let s = String::from_utf8(assembled).map_err(|_| {
                                WsProtoError::new(1007, "invalid UTF-8 in fragmented text message")
                            })?;
                            return Ok(Some(WsDecodedFrame::Text(s)));
                        }
                        return Ok(Some(WsDecodedFrame::Binary(assembled)));
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

#[inline]
pub fn clamp_ws_limit(requested: usize, default_val: usize) -> usize {
    if requested == 0 {
        default_val
    } else {
        requested.clamp(64, HARD_MAX_WS_BYTES)
    }
}

// ── Server Queues (Reactor <-> Conduit Handler Task) ─────────────────────────

pub struct WsOutboundAction {
    pub bytes: Vec<u8>,
    pub initiates_close: bool,
}

struct WsInboundInner {
    queue: VecDeque<Result<Obj, WsErr>>,
    closed: bool,
}

struct WsOutboundInner {
    queue: VecDeque<WsOutboundAction>,
    queued_bytes: usize,
    closed: bool,
    close_requested: bool,
    waker: Option<ReactorWakeCb>,
}

pub struct ServerWsQueues {
    inbound: Mutex<WsInboundInner>,
    inbound_cv: Condvar,
    outbound: Mutex<WsOutboundInner>,
    cancel_token: crate::vm::CancelToken,
    max_frame_bytes: AtomicUsize,
    max_message_bytes: AtomicUsize,
    limits_gen: AtomicU64,
}

impl ServerWsQueues {
    fn new(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        cancel_token: crate::vm::CancelToken,
    ) -> Self {
        Self {
            inbound: Mutex::new(WsInboundInner {
                queue: VecDeque::new(),
                closed: false,
            }),
            inbound_cv: Condvar::new(),
            outbound: Mutex::new(WsOutboundInner {
                queue: VecDeque::new(),
                queued_bytes: 0,
                closed: false,
                close_requested: false,
                waker: None,
            }),
            cancel_token,
            max_frame_bytes: AtomicUsize::new(clamp_ws_limit(
                max_frame_bytes,
                DEFAULT_MAX_FRAME_BYTES,
            )),
            max_message_bytes: AtomicUsize::new(clamp_ws_limit(
                max_message_bytes,
                DEFAULT_MAX_MESSAGE_BYTES,
            )),
            limits_gen: AtomicU64::new(0),
        }
    }

    pub fn set_waker(&self, waker: Option<ReactorWakeCb>) {
        let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        out.waker = waker;
    }

    pub fn clear_waker(&self) {
        self.set_waker(None);
    }

    #[inline]
    pub fn inbound_has_capacity(&self) -> bool {
        let guard = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        !guard.closed && guard.queue.len() < MAX_WS_INBOUND_QUEUE
    }

    pub fn push_inbound_text(&self, text: String) {
        self.push_inbound_item(Ok(make_ws_text_message(text)));
    }

    pub fn push_inbound_binary(&self, data: Vec<u8>) {
        self.push_inbound_item(Ok(make_ws_binary_message(data)));
    }

    pub fn push_inbound_item(&self, item: Result<Obj, WsErr>) {
        let is_err = item.is_err();
        {
            let mut guard = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed {
                return;
            }
            if is_err {
                guard.closed = true;
            }
            guard.queue.push_back(item);
            self.inbound_cv.notify_all();
        }
        if is_err {
            self.cancel_token.cancel();
        }
    }

    pub fn mark_peer_closed(&self) {
        {
            let mut guard = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            self.inbound_cv.notify_all();
        }
        self.cancel_token.cancel();
    }

    pub fn mark_closed(&self) {
        {
            let mut guard = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            self.inbound_cv.notify_all();
        }
        {
            let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            out.closed = true;
            out.queue.clear();
            out.queued_bytes = 0;
            out.waker = None;
        }
        self.cancel_token.cancel();
    }

    fn wake_reactor(&self) {
        let waker = {
            let out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            out.waker.clone()
        };
        if let Some(w) = waker {
            w();
        }
    }

    fn pop_inbound_timeout(&self, timeout_ms: Option<i64>) -> Result<Option<Obj>, WsErr> {
        let (res, need_wake) = {
            let mut guard = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            let was_full = guard.queue.len() >= MAX_WS_INBOUND_QUEUE;
            let val = if let Some(item) = guard.queue.pop_front() {
                Some(item)
            } else if guard.closed {
                None
            } else if let Some(ms) = timeout_ms {
                if ms <= 0 {
                    return Ok(None);
                }
                let deadline = Instant::now() + Duration::from_millis(ms as u64);
                while guard.queue.is_empty() && !guard.closed {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    let (next, wait_res) = self
                        .inbound_cv
                        .wait_timeout(guard, deadline - now)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next;
                    if wait_res.timed_out() && guard.queue.is_empty() {
                        return Ok(None);
                    }
                }
                guard.queue.pop_front()
            } else {
                while guard.queue.is_empty() && !guard.closed {
                    guard = self
                        .inbound_cv
                        .wait(guard)
                        .unwrap_or_else(|e| e.into_inner());
                }
                guard.queue.pop_front()
            };
            let need_wake = was_full && val.is_some() && !guard.closed;
            (val, need_wake)
        };
        if need_wake {
            self.wake_reactor();
        }
        match res {
            Some(Ok(obj)) => Ok(Some(obj)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    pub(crate) fn enqueue_outbound(&self, bytes: Vec<u8>, initiates_close: bool) -> Result<(), WsErr> {
        let len = bytes.len();
        let waker = {
            let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            if out.closed || out.close_requested {
                return Err(WsErr::new("closed", "WebSocket connection is closed"));
            }
            if !initiates_close
                && (out.queue.len() >= MAX_WS_OUTBOUND_FRAMES
                    || out.queued_bytes.saturating_add(len) > MAX_WS_OUTBOUND_BYTES)
            {
                return Err(WsErr::new(
                    "backpressure",
                    "WebSocket outbound buffer is full",
                ));
            }
            if initiates_close {
                out.close_requested = true;
            }
            out.queued_bytes += len;
            out.queue.push_back(WsOutboundAction {
                bytes,
                initiates_close,
            });
            out.waker.clone()
        };
        if let Some(w) = waker {
            w();
        }
        if initiates_close {
            self.cancel_token.cancel();
        }
        Ok(())
    }

    pub fn pop_outbound(&self) -> Option<WsOutboundAction> {
        let mut out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        let item = out.queue.pop_front()?;
        out.queued_bytes = out.queued_bytes.saturating_sub(item.bytes.len());
        Some(item)
    }

    pub fn is_closed(&self) -> bool {
        let inb = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        let out = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        inb.closed || out.closed || out.close_requested
    }

    pub fn limits(&self) -> (u64, usize, usize) {
        (
            self.limits_gen.load(Ordering::Acquire),
            self.max_frame_bytes.load(Ordering::Acquire),
            self.max_message_bytes.load(Ordering::Acquire),
        )
    }

    fn set_limits(&self, max_frame_bytes: usize, max_message_bytes: usize) {
        self.max_frame_bytes.store(
            clamp_ws_limit(max_frame_bytes, DEFAULT_MAX_FRAME_BYTES),
            Ordering::Release,
        );
        self.max_message_bytes.store(
            clamp_ws_limit(max_message_bytes, DEFAULT_MAX_MESSAGE_BYTES),
            Ordering::Release,
        );
        self.limits_gen.fetch_add(1, Ordering::Release);
        self.wake_reactor();
    }
}

// ── Client State (`ws://` / `wss://`) ────────────────────────────────────────

struct WsClientReader<S: Read> {
    stream: S,
    decoder: WsFrameDecoder,
    close_sent: bool,
    closed: bool,
}

enum ClientIoBackend {
    Plain {
        writer: Mutex<TcpStream>,
        reader: Mutex<WsClientReader<TcpStream>>,
    },
    Tls {
        pending_tx: Mutex<VecDeque<Vec<u8>>>,
        io: Mutex<WsClientReader<Box<TlsStream<TcpStream>>>>,
    },
}

pub struct ClientWsState {
    backend: ClientIoBackend,
    closed_flag: AtomicBool,
}

impl ClientWsState {
    fn from_transport(
        transport: Transport,
        leftover: &[u8],
        max_frame: usize,
        max_msg: usize,
    ) -> Result<Self, WsErr> {
        let mut decoder = WsFrameDecoder::new(false, max_frame, max_msg);
        decoder.feed(leftover);
        match transport {
            Transport::Plain(stream) => {
                let _ = stream.set_read_timeout(None);
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let reader_stream = stream
                    .try_clone()
                    .map_err(|e| WsErr::new("io_error", format!("failed to clone socket: {}", e)))?;
                Ok(Self {
                    backend: ClientIoBackend::Plain {
                        writer: Mutex::new(stream),
                        reader: Mutex::new(WsClientReader {
                            stream: reader_stream,
                            decoder,
                            close_sent: false,
                            closed: false,
                        }),
                    },
                    closed_flag: AtomicBool::new(false),
                })
            }
            Transport::Tls(tls_stream) => {
                let _ = tls_stream.get_ref().set_read_timeout(None);
                let _ = tls_stream
                    .get_ref()
                    .set_write_timeout(Some(Duration::from_secs(30)));
                Ok(Self {
                    backend: ClientIoBackend::Tls {
                        pending_tx: Mutex::new(VecDeque::new()),
                        io: Mutex::new(WsClientReader {
                            stream: tls_stream,
                            decoder,
                            close_sent: false,
                            closed: false,
                        }),
                    },
                    closed_flag: AtomicBool::new(false),
                })
            }
        }
    }

    fn write_frame_bytes(&self, bytes: Vec<u8>, marks_close: bool) -> Result<(), WsErr> {
        if self.closed_flag.load(Ordering::Acquire) {
            return Err(WsErr::new("closed", "WebSocket connection is closed"));
        }
        match &self.backend {
            ClientIoBackend::Plain { writer, .. } => {
                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                if self.closed_flag.load(Ordering::Acquire) {
                    return Err(WsErr::new("closed", "WebSocket connection is closed"));
                }
                if let Err(e) = w.write_all(&bytes).and_then(|()| w.flush()) {
                    self.closed_flag.store(true, Ordering::Release);
                    return Err(WsErr::new("io_error", e.to_string()));
                }
                if marks_close {
                    self.closed_flag.store(true, Ordering::Release);
                    let _ = w.shutdown(std::net::Shutdown::Both);
                }
                Ok(())
            }
            ClientIoBackend::Tls { pending_tx, io } => {
                {
                    let mut q = pending_tx.lock().unwrap_or_else(|e| e.into_inner());
                    if q.len() >= MAX_WS_OUTBOUND_FRAMES {
                        return Err(WsErr::new(
                            "backpressure",
                            "WebSocket outbound buffer is full",
                        ));
                    }
                    q.push_back(bytes);
                }
                if let Ok(mut guard) = io.try_lock() {
                    let res = Self::flush_tls_pending(&mut guard, pending_tx, &self.closed_flag);
                    if marks_close {
                        self.closed_flag.store(true, Ordering::Release);
                        let _ = guard.stream.get_ref().shutdown(std::net::Shutdown::Both);
                    }
                    return res;
                }
                if marks_close {
                    self.closed_flag.store(true, Ordering::Release);
                }
                Ok(())
            }
        }
    }

    fn flush_tls_pending(
        guard: &mut WsClientReader<Box<TlsStream<TcpStream>>>,
        pending_tx: &Mutex<VecDeque<Vec<u8>>>,
        closed_flag: &AtomicBool,
    ) -> Result<(), WsErr> {
        loop {
            let next = {
                let mut q = pending_tx.lock().unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some(frame) = next else {
                return Ok(());
            };
            if let Err(e) = guard.stream.write_all(&frame).and_then(|()| guard.stream.flush()) {
                closed_flag.store(true, Ordering::Release);
                guard.closed = true;
                return Err(WsErr::new("io_error", e.to_string()));
            }
        }
    }

    fn set_limits(&self, max_frame_bytes: usize, max_message_bytes: usize) {
        match &self.backend {
            ClientIoBackend::Plain { reader, .. } => {
                reader
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .decoder
                    .set_limits(max_frame_bytes, max_message_bytes);
            }
            ClientIoBackend::Tls { io, .. } => {
                io.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .decoder
                    .set_limits(max_frame_bytes, max_message_bytes);
            }
        }
    }

    fn recv_timeout(&self, timeout_ms: Option<i64>) -> Result<Option<Obj>, WsErr> {
        let deadline = timeout_ms.map(|ms| {
            if ms <= 0 {
                Instant::now()
            } else {
                Instant::now() + Duration::from_millis(ms as u64)
            }
        });

        match &self.backend {
            ClientIoBackend::Plain { writer, reader } => {
                let mut r = reader.lock().unwrap_or_else(|e| e.into_inner());
                let send_reply = |bytes: &[u8]| {
                    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = w.write_all(bytes);
                    let _ = w.flush();
                };
                Self::drive_client_reader(
                    &mut r,
                    &self.closed_flag,
                    deadline,
                    &send_reply,
                )
            }
            ClientIoBackend::Tls { pending_tx, io } => {
                let mut r = io.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    Self::flush_tls_pending(&mut r, pending_tx, &self.closed_flag)?;
                    if r.closed || self.closed_flag.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    match r.decoder.next_frame() {
                        Ok(Some(WsDecodedFrame::Text(t))) => return Ok(Some(make_ws_text_message(t))),
                        Ok(Some(WsDecodedFrame::Binary(b))) => {
                            return Ok(Some(make_ws_binary_message(b)));
                        }
                        Ok(Some(WsDecodedFrame::Pong(_))) => continue,
                        Ok(Some(WsDecodedFrame::Ping(p))) => {
                            let mask = random_mask_key()?;
                            let pong = encode_ws_frame(OP_PONG, &p, Some(mask));
                            let _ = r.stream.write_all(&pong).and_then(|()| r.stream.flush());
                            continue;
                        }
                        Ok(Some(WsDecodedFrame::Close(code, _))) => {
                            if !r.close_sent {
                                r.close_sent = true;
                                if let Ok(mask) = random_mask_key() {
                                    let reply_code = code.unwrap_or(1000);
                                    let close = encode_ws_close_frame(Some(reply_code), "", Some(mask));
                                    let _ = r.stream.write_all(&close).and_then(|()| r.stream.flush());
                                }
                            }
                            r.closed = true;
                            self.closed_flag.store(true, Ordering::Release);
                            let _ = r.stream.get_ref().shutdown(std::net::Shutdown::Both);
                            return Ok(None);
                        }
                        Ok(None) => {}
                        Err(proto) => {
                            if !r.close_sent {
                                r.close_sent = true;
                                if let Ok(mask) = random_mask_key() {
                                    let close = encode_ws_close_frame(
                                        Some(proto.close_code),
                                        &proto.message,
                                        Some(mask),
                                    );
                                    let _ = r.stream.write_all(&close).and_then(|()| r.stream.flush());
                                }
                            }
                            r.closed = true;
                            self.closed_flag.store(true, Ordering::Release);
                            return Err(WsErr::new("protocol_error", proto.message));
                        }
                    }

                    let slice = if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            let _ = r.stream.get_ref().set_read_timeout(None);
                            return Ok(None);
                        }
                        dl.saturating_duration_since(now)
                            .min(Duration::from_millis(25))
                    } else {
                        Duration::from_millis(25)
                    };
                    let _ = r.stream.get_ref().set_read_timeout(Some(slice));
                    let mut buf = [0u8; 16 * 1024];
                    match r.stream.read(&mut buf) {
                        Ok(0) => {
                            r.closed = true;
                            self.closed_flag.store(true, Ordering::Release);
                            return Ok(None);
                        }
                        Ok(n) => r.decoder.feed(&buf[..n]),
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                        {
                            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                                let _ = r.stream.get_ref().set_read_timeout(None);
                                return Ok(None);
                            }
                            continue;
                        }
                        Err(e) => {
                            r.closed = true;
                            self.closed_flag.store(true, Ordering::Release);
                            return Err(WsErr::new("io_error", e.to_string()));
                        }
                    }
                }
            }
        }
    }

    fn drive_client_reader<S: Read + ClientTimeoutTarget>(
        r: &mut WsClientReader<S>,
        closed_flag: &AtomicBool,
        deadline: Option<Instant>,
        send_reply: &dyn Fn(&[u8]),
    ) -> Result<Option<Obj>, WsErr> {
        loop {
            if r.closed || closed_flag.load(Ordering::Acquire) {
                return Ok(None);
            }
            match r.decoder.next_frame() {
                Ok(Some(WsDecodedFrame::Text(t))) => return Ok(Some(make_ws_text_message(t))),
                Ok(Some(WsDecodedFrame::Binary(b))) => return Ok(Some(make_ws_binary_message(b))),
                Ok(Some(WsDecodedFrame::Pong(_))) => continue,
                Ok(Some(WsDecodedFrame::Ping(p))) => {
                    let mask = random_mask_key()?;
                    let pong = encode_ws_frame(OP_PONG, &p, Some(mask));
                    send_reply(&pong);
                    continue;
                }
                Ok(Some(WsDecodedFrame::Close(code, _))) => {
                    if !r.close_sent {
                        r.close_sent = true;
                        if let Ok(mask) = random_mask_key() {
                            let reply_code = code.unwrap_or(1000);
                            let close = encode_ws_close_frame(Some(reply_code), "", Some(mask));
                            send_reply(&close);
                        }
                    }
                    r.closed = true;
                    closed_flag.store(true, Ordering::Release);
                    return Ok(None);
                }
                Ok(None) => {}
                Err(proto) => {
                    if !r.close_sent {
                        r.close_sent = true;
                        if let Ok(mask) = random_mask_key() {
                            let close = encode_ws_close_frame(
                                Some(proto.close_code),
                                &proto.message,
                                Some(mask),
                            );
                            send_reply(&close);
                        }
                    }
                    r.closed = true;
                    closed_flag.store(true, Ordering::Release);
                    return Err(WsErr::new("protocol_error", proto.message));
                }
            }

            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    r.stream.apply_read_timeout(None);
                    return Ok(None);
                }
                let rem = dl.saturating_duration_since(now);
                r.stream
                    .apply_read_timeout(Some(rem.max(Duration::from_millis(1))));
            } else {
                r.stream.apply_read_timeout(None);
            }

            let mut buf = [0u8; 16 * 1024];
            match r.stream.read(&mut buf) {
                Ok(0) => {
                    r.closed = true;
                    closed_flag.store(true, Ordering::Release);
                    return Ok(None);
                }
                Ok(n) => r.decoder.feed(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        r.stream.apply_read_timeout(None);
                        return Ok(None);
                    }
                    continue;
                }
                Err(e) => {
                    r.closed = true;
                    closed_flag.store(true, Ordering::Release);
                    return Err(WsErr::new("io_error", e.to_string()));
                }
            }
        }
    }
}

trait ClientTimeoutTarget {
    fn apply_read_timeout(&self, timeout: Option<Duration>);
}

impl ClientTimeoutTarget for TcpStream {
    fn apply_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.set_read_timeout(timeout);
    }
}

// ── Shared `WsConn` Handle & Global Registry ─────────────────────────────────

enum WsBackend {
    Server(Arc<ServerWsQueues>),
    Client(Arc<ClientWsState>),
}

pub struct WsConnState {
    pub path: Box<str>,
    pub protocol: Option<Box<str>>,
    backend: WsBackend,
}

impl WsConnState {
    pub(crate) fn open_server(
        path: String,
        protocol: Option<String>,
        max_frame_bytes: usize,
        max_message_bytes: usize,
        cancel_token: crate::vm::CancelToken,
    ) -> (u64, Arc<Self>) {
        let queues = Arc::new(ServerWsQueues::new(
            max_frame_bytes,
            max_message_bytes,
            cancel_token,
        ));
        let state = Arc::new(Self {
            path: path.into_boxed_str(),
            protocol: protocol.map(String::into_boxed_str),
            backend: WsBackend::Server(queues),
        });
        let id = register_ws_conn(Arc::clone(&state));
        (id, state)
    }

    pub fn server_queues(&self) -> Option<&Arc<ServerWsQueues>> {
        match &self.backend {
            WsBackend::Server(q) => Some(q),
            WsBackend::Client(_) => None,
        }
    }

    pub fn clear_waker(&self) {
        if let WsBackend::Server(q) = &self.backend {
            q.clear_waker();
        }
    }

    pub fn mark_closed(&self) {
        if let WsBackend::Server(q) = &self.backend {
            q.mark_closed();
        }
    }

    pub fn send_text(&self, text: &str) -> Result<(), WsErr> {
        match &self.backend {
            WsBackend::Server(q) => {
                let frame = encode_ws_frame(OP_TEXT, text.as_bytes(), None);
                q.enqueue_outbound(frame, false)
            }
            WsBackend::Client(c) => {
                let mask = random_mask_key()?;
                let frame = encode_ws_frame(OP_TEXT, text.as_bytes(), Some(mask));
                c.write_frame_bytes(frame, false)
            }
        }
    }

    pub fn send_bytes(&self, data: &[u8]) -> Result<(), WsErr> {
        match &self.backend {
            WsBackend::Server(q) => {
                let frame = encode_ws_frame(OP_BINARY, data, None);
                q.enqueue_outbound(frame, false)
            }
            WsBackend::Client(c) => {
                let mask = random_mask_key()?;
                let frame = encode_ws_frame(OP_BINARY, data, Some(mask));
                c.write_frame_bytes(frame, false)
            }
        }
    }

    pub fn ping(&self, payload: &[u8]) -> Result<(), WsErr> {
        if payload.len() > 125 {
            return Err(WsErr::new(
                "invalid_input",
                "WebSocket ping payload cannot exceed 125 bytes",
            ));
        }
        match &self.backend {
            WsBackend::Server(q) => {
                let frame = encode_ws_frame(OP_PING, payload, None);
                q.enqueue_outbound(frame, false)
            }
            WsBackend::Client(c) => {
                let mask = random_mask_key()?;
                let frame = encode_ws_frame(OP_PING, payload, Some(mask));
                c.write_frame_bytes(frame, false)
            }
        }
    }

    pub fn close(&self, code: Option<i64>, reason: &str) -> Result<(), WsErr> {
        let code_u16 = match code {
            None => 1000u16,
            Some(c) => {
                let Ok(cu) = u16::try_from(c) else {
                    return Err(WsErr::new(
                        "invalid_input",
                        format!("invalid WebSocket close code {}", c),
                    ));
                };
                if !is_valid_close_code(cu) {
                    return Err(WsErr::new(
                        "invalid_input",
                        format!("invalid WebSocket close code {}", cu),
                    ));
                }
                cu
            }
        };
        match &self.backend {
            WsBackend::Server(q) => {
                if q.is_closed() {
                    return Ok(());
                }
                let frame = encode_ws_close_frame(Some(code_u16), reason, None);
                match q.enqueue_outbound(frame, true) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind == "closed" => Ok(()),
                    Err(e) => Err(e),
                }
            }
            WsBackend::Client(c) => {
                if c.closed_flag.load(Ordering::Acquire) {
                    return Ok(());
                }
                let mask = random_mask_key()?;
                let frame = encode_ws_close_frame(Some(code_u16), reason, Some(mask));
                match c.write_frame_bytes(frame, true) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind == "closed" => Ok(()),
                    Err(e) => Err(e),
                }
            }
        }
    }

    pub fn recv(&self, timeout_ms: Option<i64>) -> Result<Option<Obj>, WsErr> {
        match &self.backend {
            WsBackend::Server(q) => q.pop_inbound_timeout(timeout_ms),
            WsBackend::Client(c) => c.recv_timeout(timeout_ms),
        }
    }

    pub fn is_closed(&self) -> bool {
        match &self.backend {
            WsBackend::Server(q) => q.is_closed(),
            WsBackend::Client(c) => c.closed_flag.load(Ordering::Acquire),
        }
    }

    pub fn set_limits(&self, max_frame_bytes: usize, max_message_bytes: usize) {
        match &self.backend {
            WsBackend::Server(q) => q.set_limits(max_frame_bytes, max_message_bytes),
            WsBackend::Client(c) => c.set_limits(max_frame_bytes, max_message_bytes),
        }
    }
}

fn ws_registry() -> &'static Mutex<HashMap<u64, Arc<WsConnState>, FxBuildHasher>> {
    static WS_CONNS: OnceLock<Mutex<HashMap<u64, Arc<WsConnState>, FxBuildHasher>>> =
        OnceLock::new();
    WS_CONNS.get_or_init(|| Mutex::new(HashMap::with_hasher(FxBuildHasher)))
}

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

fn register_ws_conn(state: Arc<WsConnState>) -> u64 {
    let id = NEXT_WS_ID.fetch_add(1, Ordering::Relaxed);
    let mut reg = ws_registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.insert(id, state);
    id
}

pub fn get_ws_conn(id: u64) -> Option<Arc<WsConnState>> {
    let reg = ws_registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.get(&id).cloned()
}

// ── Client Connect (`ws://` and `wss://`) ─────────────────────────────────────

struct ParsedWsUrl {
    is_wss: bool,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_ws_url(raw: &str) -> Result<ParsedWsUrl, WsErr> {
    let (is_wss, rest) = if let Some(r) = raw.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(WsErr::new(
            "invalid_url",
            "WebSocket URL must start with ws:// or wss://",
        ));
    };
    if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(WsErr::new("invalid_url", "Invalid WebSocket URL"));
    }
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, pq) = rest.split_at(idx);
            let pq_str = if pq.starts_with('/') {
                pq.to_string()
            } else {
                format!("/{}", pq)
            };
            (auth, pq_str)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(WsErr::new("invalid_url", "Invalid WebSocket authority"));
    }
    let default_port = if is_wss { 443 } else { 80 };
    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(WsErr::new("invalid_url", "Unclosed IPv6 host in URL"));
        };
        let ip_host = &after_open[..close_idx];
        let rem = &after_open[close_idx + 1..];
        let port = if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| WsErr::new("invalid_url", "Invalid port in URL"))?
        } else if rem.is_empty() {
            default_port
        } else {
            return Err(WsErr::new("invalid_url", "Invalid host/port in URL"));
        };
        let hh = if port == default_port {
            format!("[{}]", ip_host)
        } else {
            format!("[{}]:{}", ip_host, port)
        };
        (ip_host.to_string(), port, hh)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| WsErr::new("invalid_url", "Invalid port in URL"))?;
        let hh = if port == default_port {
            h.to_string()
        } else {
            format!("{}:{}", h, port)
        };
        (h.to_string(), port, hh)
    } else {
        (authority.to_string(), default_port, authority.to_string())
    };
    if host.is_empty() {
        return Err(WsErr::new("invalid_url", "Missing host in WebSocket URL"));
    }
    Ok(ParsedWsUrl {
        is_wss,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn check_ws_target_host_allowed(parsed: &ParsedWsUrl, deny_private: bool) -> Result<(), WsErr> {
    if !deny_private {
        return Ok(());
    }
    let clean = parsed.host.trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return Err(WsErr::new(
            "blocked_addr",
            format!("refusing WebSocket connection to restricted host '{}'", parsed.host),
        ));
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>()
        && is_private_or_special_ip(ip)
    {
        return Err(WsErr::new(
            "blocked_addr",
            format!(
                "refusing WebSocket connection to private or restricted address {}",
                ip
            ),
        ));
    }
    Ok(())
}

pub fn ws_connect_checked(
    url: &str,
    headers: &[(String, String)],
    deny_private_addrs: bool,
    timeout_ms: u64,
    permissions: &Permissions,
) -> Result<Obj, String> {
    ws_connect_with_tls_config(url, headers, deny_private_addrs, timeout_ms, permissions, None)
}

pub fn ws_connect_with_tls_config(
    url: &str,
    headers: &[(String, String)],
    deny_private_addrs: bool,
    timeout_ms: u64,
    permissions: &Permissions,
    tls_override: Option<TlsConfig>,
) -> Result<Obj, String> {
    let parsed = match parse_ws_url(url) {
        Ok(p) => p,
        Err(e) => return Ok(e.into_obj()),
    };
    permissions.check_net(&parsed.host, parsed.port)?;

    if let Err(e) = check_ws_target_host_allowed(&parsed, deny_private_addrs) {
        return Ok(e.into_obj());
    }

    let addr_str = format!("{}:{}", parsed.host, parsed.port);
    let addrs: Vec<_> = match addr_str.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return Ok(make_ws_error(
                "dns_error",
                format!("failed to resolve {}: {}", addr_str, e),
            ));
        }
    };
    if addrs.is_empty() {
        return Ok(make_ws_error(
            "dns_error",
            format!("no addresses resolved for {}", addr_str),
        ));
    }
    if deny_private_addrs {
        for addr in &addrs {
            if is_private_or_special_ip(addr.ip()) {
                return Ok(make_ws_error(
                    "blocked_addr",
                    format!(
                        "refusing WebSocket connection to private or restricted address {} (resolved from {})",
                        addr.ip(),
                        parsed.host
                    ),
                ));
            }
        }
    }

    let eff_timeout = if timeout_ms == 0 {
        Duration::from_millis(DEFAULT_WS_CONNECT_TIMEOUT_MS)
    } else {
        Duration::from_millis(timeout_ms.clamp(100, 120_000))
    };
    let deadline = Instant::now() + eff_timeout;
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(make_ws_error("timeout", "WebSocket connect timed out"));
        }
        match TcpStream::connect_timeout(&addr, rem.min(Duration::from_secs(10))) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let stream = match tcp {
        Some(s) => s,
        None => {
            return Ok(make_ws_error(
                "connect_error",
                format!(
                    "failed to connect to {}: {}",
                    addr_str,
                    last_err.map(|e| e.to_string()).unwrap_or_default()
                ),
            ));
        }
    };
    let _ = stream.set_nodelay(true);
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Ok(make_ws_error("timeout", "WebSocket connect timed out"));
    }
    let _ = stream.set_read_timeout(Some(rem));
    let _ = stream.set_write_timeout(Some(rem));

    let mut transport = if parsed.is_wss {
        let mut cfg = tls_override.unwrap_or_else(|| {
            let mut c = TlsConfig::new(&parsed.host);
            c.verify = VerifyMode::VerifyFull;
            c
        });
        cfg.alpn = vec![b"http/1.1"];
        cfg.min_version = TlsVersion::Tls12;
        cfg.handshake_timeout = rem;
        match crate::native::tls::connect(stream, &cfg) {
            Ok(tls_stream) => Transport::Tls(Box::new(tls_stream)),
            Err(e) => {
                let kind = if e.is_certificate_error() {
                    "certificate_error"
                } else {
                    "tls_error"
                };
                return Ok(make_ws_error(kind, e.to_string()));
            }
        }
    } else {
        Transport::Plain(stream)
    };

    let mut key_bytes = [0u8; 16];
    if let Err(e) = fill_random_bytes(&mut key_bytes) {
        return Ok(make_ws_error("crypto_error", e));
    }
    let sec_key = encode_base64(&key_bytes);
    let expected_accept = compute_ws_accept(&sec_key);

    let mut req = Vec::with_capacity(256);
    req.extend_from_slice(
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {}\r\n",
            parsed.path_and_query, parsed.host_header, sec_key
        )
        .as_bytes(),
    );
    for (hk, hv) in headers {
        if hk.eq_ignore_ascii_case("host")
            || hk.eq_ignore_ascii_case("upgrade")
            || hk.eq_ignore_ascii_case("connection")
            || hk.eq_ignore_ascii_case("sec-websocket-version")
            || hk.eq_ignore_ascii_case("sec-websocket-key")
        {
            continue;
        }
        if !is_valid_header_name(hk) || !is_valid_header_value(hv) {
            return Ok(make_ws_error(
                "invalid_header",
                format!("invalid WebSocket handshake header '{}'", hk),
            ));
        }
        req.extend_from_slice(hk.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(hv.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");

    if let Err(e) = transport.write_all(&req).and_then(|()| transport.flush()) {
        return Ok(make_ws_error("io_error", e.to_string()));
    }

    let mut head_buf = Vec::with_capacity(1024);
    let mut head_end = None;
    let mut chunk = [0u8; 2048];
    while head_end.is_none() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(make_ws_error("timeout", "WebSocket handshake timed out"));
        }
        let _ = transport.set_read_timeout(Some(rem));
        match transport.read(&mut chunk) {
            Ok(0) => {
                return Ok(make_ws_error(
                    "handshake_error",
                    "unexpected EOF during WebSocket handshake",
                ));
            }
            Ok(n) => {
                if head_buf.len() + n > MAX_HANDSHAKE_HEAD_BYTES {
                    return Ok(make_ws_error(
                        "handshake_error",
                        "WebSocket handshake response headers too large",
                    ));
                }
                head_buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = crate::native::http::find_crlf_crlf(&head_buf) {
                    head_end = Some(end);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(make_ws_error("timeout", "WebSocket handshake timed out"));
            }
            Err(e) => return Ok(make_ws_error("io_error", e.to_string())),
        }
    }
    let Some(end) = head_end else {
        return Ok(make_ws_error(
            "handshake_error",
            "incomplete WebSocket handshake response",
        ));
    };
    let head_str = match std::str::from_utf8(&head_buf[..end - 4]) {
        Ok(s) => s,
        Err(_) => {
            return Ok(make_ws_error(
                "handshake_error",
                "non-UTF8 WebSocket handshake response",
            ));
        }
    };
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u16>().ok());
    if status_code != Some(101) {
        return Ok(make_ws_error(
            "handshake_error",
            format!("expected HTTP 101 Switching Protocols, got '{}'", status_line),
        ));
    }

    let mut upgrade_ok = false;
    let mut conn_ok = false;
    let mut accept_val: Option<&str> = None;
    let mut negotiated_proto: Option<String> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            let v = val.trim();
            if n.eq_ignore_ascii_case("upgrade") && header_contains_token(v, "websocket") {
                upgrade_ok = true;
            } else if n.eq_ignore_ascii_case("connection") && header_contains_token(v, "upgrade") {
                conn_ok = true;
            } else if n.eq_ignore_ascii_case("sec-websocket-accept") {
                accept_val = Some(v);
            } else if n.eq_ignore_ascii_case("sec-websocket-protocol") && !v.is_empty() {
                negotiated_proto = Some(v.to_string());
            }
        }
    }
    if !upgrade_ok || !conn_ok {
        return Ok(make_ws_error(
            "handshake_error",
            "missing Upgrade/Connection WebSocket response headers",
        ));
    }
    let Some(got_accept) = accept_val else {
        return Ok(make_ws_error(
            "handshake_error",
            "missing Sec-WebSocket-Accept header",
        ));
    };
    if !constant_time_eq(got_accept.as_bytes(), expected_accept.as_bytes()) {
        return Ok(make_ws_error(
            "handshake_error",
            "Sec-WebSocket-Accept mismatch",
        ));
    }

    let leftover = &head_buf[end..];
    let client_state = match ClientWsState::from_transport(
        transport,
        leftover,
        DEFAULT_MAX_FRAME_BYTES,
        DEFAULT_MAX_MESSAGE_BYTES,
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => return Ok(e.into_obj()),
    };
    let conn = Arc::new(WsConnState {
        path: parsed.path_and_query.into_boxed_str(),
        protocol: negotiated_proto.map(String::into_boxed_str),
        backend: WsBackend::Client(client_state),
    });
    let id = register_ws_conn(conn);
    Ok(make_ws_conn_obj(id))
}

// ── Blocking Server Driver (Non-Reactor Platforms / Windows Fallback) ────────

#[allow(dead_code)]
pub fn drive_ws_connection_blocking(
    mut stream: TcpStream,
    state: &Arc<WsConnState>,
    stop_flag: &AtomicBool,
) {
    let Some(queues) = state.server_queues() else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let (_, init_frame, init_msg) = queues.limits();
    let mut decoder = WsFrameDecoder::new(true, init_frame, init_msg);
    let mut last_gen = 0u64;
    let mut close_sent = false;
    let mut rx_buf = [0u8; 16 * 1024];

    'outer: loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let (cur_gen, mf, mm) = queues.limits();
        if cur_gen != last_gen {
            decoder.set_limits(mf, mm);
            last_gen = cur_gen;
        }

        let mut closing_now = false;
        while let Some(action) = queues.pop_outbound() {
            if action.initiates_close {
                if !close_sent {
                    close_sent = true;
                    if stream.write_all(&action.bytes).is_err() || stream.flush().is_err() {
                        closing_now = true;
                        break;
                    }
                }
                closing_now = true;
                break;
            }
            if stream.write_all(&action.bytes).is_err() || stream.flush().is_err() {
                closing_now = true;
                break;
            }
        }
        if closing_now {
            break;
        }

        if queues.inbound_has_capacity() {
            match stream.read(&mut rx_buf) {
                Ok(0) => {
                    queues.mark_peer_closed();
                    break;
                }
                Ok(n) => {
                    decoder.feed(&rx_buf[..n]);
                    loop {
                        match decoder.next_frame() {
                            Ok(Some(WsDecodedFrame::Text(t))) => queues.push_inbound_text(t),
                            Ok(Some(WsDecodedFrame::Binary(b))) => queues.push_inbound_binary(b),
                            Ok(Some(WsDecodedFrame::Ping(p))) => {
                                let pong = encode_ws_frame(OP_PONG, &p, None);
                                if stream.write_all(&pong).is_err() || stream.flush().is_err() {
                                    break 'outer;
                                }
                            }
                            Ok(Some(WsDecodedFrame::Pong(_))) => {}
                            Ok(Some(WsDecodedFrame::Close(code, _))) => {
                                if !close_sent {
                                    let reply = encode_ws_close_frame(
                                        Some(code.unwrap_or(1000)),
                                        "",
                                        None,
                                    );
                                    let _ = stream.write_all(&reply);
                                    let _ = stream.flush();
                                }
                                queues.mark_peer_closed();
                                break 'outer;
                            }
                            Ok(None) => break,
                            Err(proto) => {
                                if !close_sent {
                                    let reply = encode_ws_close_frame(
                                        Some(proto.close_code),
                                        &proto.message,
                                        None,
                                    );
                                    let _ = stream.write_all(&reply);
                                    let _ = stream.flush();
                                }
                                queues.push_inbound_item(Err(WsErr::new(
                                    "protocol_error",
                                    proto.message,
                                )));
                                break 'outer;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => {
                    queues.mark_peer_closed();
                    break;
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    queues.mark_closed();
}

// ── Extension Extraction Helpers ─────────────────────────────────────────────

#[inline]
pub fn msg_is_text(obj: &Obj) -> Option<bool> {
    let Obj::Record(rec) = obj.resolved() else {
        return None;
    };
    if rec.schema_id != SCHEMA_WS_MESSAGE {
        return None;
    }
    Some(matches!(rec.get_obj(0), Obj::Str(s) if s.as_str() == "text"))
}

#[inline]
pub fn msg_is_binary(obj: &Obj) -> Option<bool> {
    let Obj::Record(rec) = obj.resolved() else {
        return None;
    };
    if rec.schema_id != SCHEMA_WS_MESSAGE {
        return None;
    }
    Some(matches!(rec.get_obj(0), Obj::Str(s) if s.as_str() == "binary"))
}

pub fn ws_protocol_obj(state: &WsConnState) -> Obj {
    match &state.protocol {
        Some(p) => Obj::str(p.as_ref()),
        None => Obj::Empty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_handshake_accept_and_validation() {
        // Canonical RFC 6455 §4.2.2 example key & expected accept value.
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        let ok = validate_ws_upgrade_headers(
            "GET",
            Some("websocket"),
            Some("keep-alive, Upgrade"),
            Some("13"),
            Some("dGhlIHNhbXBsZSBub25jZQ=="),
            Some("https://app.example"),
            Some("json, conduit.v1"),
            Some("https://app.example"),
            &["conduit.v1".to_string()],
        )
        .unwrap();
        assert_eq!(ok.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(ok.protocol.as_deref(), Some("conduit.v1"));

        let bad_ver = validate_ws_upgrade_headers(
            "GET",
            Some("websocket"),
            Some("Upgrade"),
            Some("8"),
            Some("dGhlIHNhbXBsZSBub25jZQ=="),
            None,
            None,
            None,
            &[],
        )
        .unwrap_err();
        assert_eq!(bad_ver.status, 426);
        assert_eq!(bad_ver.extra_header, Some(("Sec-WebSocket-Version", "13")));

        let bad_origin = validate_ws_upgrade_headers(
            "GET",
            Some("websocket"),
            Some("Upgrade"),
            Some("13"),
            Some("dGhlIHNhbXBsZSBub25jZQ=="),
            Some("https://evil.test"),
            None,
            Some("https://app.example"),
            &[],
        )
        .unwrap_err();
        assert_eq!(bad_origin.status, 403);

        let bad_key = validate_ws_upgrade_headers(
            "GET",
            Some("websocket"),
            Some("Upgrade"),
            Some("13"),
            Some("c2hvcnQ="),
            None,
            None,
            None,
            &[],
        )
        .unwrap_err();
        assert_eq!(bad_key.status, 400);
    }

    #[test]
    fn rfc6455_codec_fragmentation_masking_control_and_validation() {
        // Masked text roundtrip with partial 1-byte feeding
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        let f_text = encode_ws_frame(OP_TEXT, b"hello ws", Some(mask));
        let mut srv_dec = WsFrameDecoder::new(true, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_MESSAGE_BYTES);
        let mut got = None;
        for b in &f_text {
            srv_dec.feed(std::slice::from_ref(b));
            if let Some(frame) = srv_dec.next_frame().unwrap() {
                got = Some(frame);
            }
        }
        assert_eq!(got, Some(WsDecodedFrame::Text("hello ws".to_string())));

        // Unmasked frame rejected on server decoder
        let unmasked = encode_ws_frame(OP_TEXT, b"abc", None);
        let mut srv_dec2 = WsFrameDecoder::new(true, 1024, 4096);
        srv_dec2.feed(&unmasked);
        assert_eq!(srv_dec2.next_frame().unwrap_err().close_code, 1002);

        // Fragmented text with interleaved Ping control frame
        let mut wire = Vec::new();
        let mut f1 = encode_ws_frame(OP_TEXT, b"con", None);
        f1[0] = OP_TEXT; // FIN = 0
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(&encode_ws_frame(OP_PING, b"hb", None));
        wire.extend_from_slice(&encode_ws_frame(OP_CONT, b"duit", None));

        let mut cli_dec = WsFrameDecoder::new(false, 1024, 4096);
        cli_dec.feed(&wire);
        assert_eq!(
            cli_dec.next_frame().unwrap(),
            Some(WsDecodedFrame::Ping(b"hb".to_vec()))
        );
        assert_eq!(
            cli_dec.next_frame().unwrap(),
            Some(WsDecodedFrame::Text("conduit".to_string()))
        );
        assert_eq!(cli_dec.next_frame().unwrap(), None);

        // 16-bit & >64KiB 64-bit length framing
        let big = vec![b'x'; 70_000];
        let f_big = encode_ws_frame(OP_BINARY, &big, Some(mask));
        let mut big_dec = WsFrameDecoder::new(true, 128 * 1024, 256 * 1024);
        big_dec.feed(&f_big);
        assert_eq!(big_dec.next_frame().unwrap(), Some(WsDecodedFrame::Binary(big)));

        // Oversized frame rejected before buffering whole payload (1009)
        let mut small_lim = WsFrameDecoder::new(true, 32, 64);
        small_lim.feed(&f_big[..16]);
        assert_eq!(small_lim.next_frame().unwrap_err().close_code, 1009);

        // Invalid UTF-8 rejected with 1007
        let bad_utf8 = encode_ws_frame(OP_TEXT, &[0xFF, 0xFE], None);
        let mut utf8_dec = WsFrameDecoder::new(false, 1024, 1024);
        utf8_dec.feed(&bad_utf8);
        assert_eq!(utf8_dec.next_frame().unwrap_err().close_code, 1007);

        // Invalid close codes & 1-byte close payload rejected with 1002
        let close_1b = encode_ws_frame(OP_CLOSE, &[0x03], None);
        let mut cdec = WsFrameDecoder::new(false, 1024, 1024);
        cdec.feed(&close_1b);
        assert_eq!(cdec.next_frame().unwrap_err().close_code, 1002);

        let close_1005 = encode_ws_frame(OP_CLOSE, &1005u16.to_be_bytes(), None);
        let mut cdec2 = WsFrameDecoder::new(false, 1024, 1024);
        cdec2.feed(&close_1005);
        assert_eq!(cdec2.next_frame().unwrap_err().close_code, 1002);
    }

    #[test]
    fn rfc6455_decoder_fuzz_never_panics() {
        let mut state: u64 = 0x5EED_CAFE_BEEF_1234;
        let mut next_u8 = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };

        for case in 0..2500usize {
            let len = (next_u8() as usize) % 160;
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(next_u8());
            }
            let expect_masked = (case & 1) == 0;
            let mut dec = WsFrameDecoder::new(expect_masked, 512, 1024);
            let step = (case % 7) + 1;
            for chunk in raw.chunks(step) {
                dec.feed(chunk);
                while let Ok(Some(_)) = dec.next_frame() {}
            }
        }
    }

    #[test]
    fn wss_client_tls_handshake_and_echo_against_openssl_server() {
        use std::process::{Command, Stdio};
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("conduit_wss_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let key_path = tmp.join("srv.key");
        let crt_path = tmp.join("srv.crt");
        let cert_gen = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                crt_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(cert_gen, Ok(s) if s.success()) {
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let url = format!("wss://127.0.0.1:{}/ws", port);
        let mut tls_cfg = TlsConfig::new("127.0.0.1");
        tls_cfg.verify = VerifyMode::VerifyFull;
        tls_cfg.roots = crate::native::tls::roots::RootSource::File(crt_path.clone());

        let connect_with_retry = |cfg: &TlsConfig| -> Arc<StructData> {
            for attempt in 0..40 {
                let conn_obj = ws_connect_with_tls_config(
                    &url,
                    &[],
                    false,
                    5_000,
                    &Permissions::allow_all(),
                    Some(cfg.clone()),
                )
                .unwrap();
                let Obj::Record(rec) = conn_obj else {
                    panic!("expected WsConn or WsError record");
                };
                if rec.schema_id == SCHEMA_WS_ERROR
                    && rec.get_obj(0).format_obj() == "connect_error"
                    && attempt < 39
                {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                return rec;
            }
            unreachable!()
        };

        #[cfg(unix)]
        {
            let mut child = match Command::new("openssl")
                .args([
                    "s_server",
                    "-accept",
                    &format!("127.0.0.1:{}", port),
                    "-cert",
                    crt_path.to_str().unwrap(),
                    "-key",
                    key_path.to_str().unwrap(),
                    "-quiet",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(_) => {
                    let _ = std::fs::remove_dir_all(&tmp);
                    return;
                }
            };

            let mut s_in = child.stdin.take().unwrap();
            let mut s_out = child.stdout.take().unwrap();
            let srv_thread = std::thread::spawn(move || {
                // Read HTTP Upgrade request from decrypted stdout of openssl s_server
                let mut req = Vec::new();
                let mut b = [0u8; 256];
                let end;
                loop {
                    let n = s_out.read(&mut b).unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&b[..n]);
                    if let Some(pos) = crate::native::http::find_crlf_crlf(&req) {
                        end = pos;
                        break;
                    }
                }
                let head = std::str::from_utf8(&req[..end - 4]).unwrap();
                let key = head
                    .split("\r\n")
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                            .map(|(_, v)| v.trim().to_string())
                    })
                    .unwrap();
                let accept = compute_ws_accept(&key);
                let resp = build_ws_101_response(&accept, None, None, &[]);
                s_in.write_all(&resp).unwrap();
                s_in.flush().unwrap();

                // Read masked client text frames and echo them back unmasked
                let mut dec = WsFrameDecoder::new(true, 4096, 4096);
                dec.feed(&req[end..]);
                loop {
                    if let Some(frame) = dec.next_frame().unwrap() {
                        match frame {
                            WsDecodedFrame::Text(t) => {
                                let reply =
                                    encode_ws_frame(OP_TEXT, format!("tls:{}", t).as_bytes(), None);
                                s_in.write_all(&reply).unwrap();
                                s_in.flush().unwrap();
                            }
                            WsDecodedFrame::Close(code, _) => {
                                let c = encode_ws_close_frame(code, "", None);
                                let _ = s_in.write_all(&c);
                                let _ = s_in.flush();
                                break;
                            }
                            _ => {}
                        }
                    } else {
                        let n = s_out.read(&mut b).unwrap();
                        if n == 0 {
                            break;
                        }
                        dec.feed(&b[..n]);
                    }
                }
            });

            let rec = connect_with_retry(&tls_cfg);
            assert_eq!(rec.schema_id, SCHEMA_WS_CONN, "got error: {:?}", rec);
            let ws = get_ws_conn(rec.get_scalar(0)).unwrap();
            ws.send_text("hello-wss").unwrap();
            let msg = ws.recv(Some(2_000)).unwrap().unwrap();
            let Obj::Record(mrec) = msg else {
                panic!("expected WsMessage");
            };
            assert_eq!(mrec.get_obj(1).format_obj(), "tls:hello-wss");
            ws.close(Some(1000), "done").unwrap();

            let _ = srv_thread.join();
            let _ = child.kill();
            let _ = child.wait();
        }

        // On Windows, `openssl s_server` without `-www` cannot multiplex Winsock sockets with
        // anonymous pipe handles in `select()`, so verify the full wss:// TLS handshake + VerifyFull
        // SAN verification + encrypted HTTP Upgrade exchange against `openssl s_server -www`.
        #[cfg(windows)]
        {
            let mut child = match Command::new("openssl")
                .args([
                    "s_server",
                    "-accept",
                    &format!("127.0.0.1:{}", port),
                    "-cert",
                    crt_path.to_str().unwrap(),
                    "-key",
                    key_path.to_str().unwrap(),
                    "-www",
                    "-alpn",
                    "http/1.1",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(_) => {
                    let _ = std::fs::remove_dir_all(&tmp);
                    return;
                }
            };

            let rec = connect_with_retry(&tls_cfg);
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(rec.schema_id, SCHEMA_WS_ERROR, "unexpected record: {:?}", rec);
            assert_eq!(
                rec.get_obj(0).format_obj(),
                "handshake_error",
                "expected encrypted HTTP 200 -> handshake_error, got: {:?}",
                rec
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
