//! Pure gRPC protocol framing, status codes, timeout parsing, metadata filtering,
//! and HTTP/2 header dispatch helpers (zero VM coupling).

use std::collections::HashMap;
use std::time::Duration;

use crate::native::hpack::Header;
use crate::native::http2::{Cancelled, H2Response};

pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
pub const MAX_STATUS_MESSAGE_BYTES: usize = 1024;

pub const OK: i32 = 0;
pub const CANCELLED: i32 = 1;
pub const UNKNOWN: i32 = 2;
pub const INVALID_ARGUMENT: i32 = 3;
pub const DEADLINE_EXCEEDED: i32 = 4;
pub const NOT_FOUND: i32 = 5;
pub const ALREADY_EXISTS: i32 = 6;
pub const PERMISSION_DENIED: i32 = 7;
pub const RESOURCE_EXHAUSTED: i32 = 8;
pub const FAILED_PRECONDITION: i32 = 9;
pub const ABORTED: i32 = 10;
pub const OUT_OF_RANGE: i32 = 11;
pub const UNIMPLEMENTED: i32 = 12;
pub const INTERNAL: i32 = 13;
pub const UNAVAILABLE: i32 = 14;
pub const DATA_LOSS: i32 = 15;
pub const UNAUTHENTICATED: i32 = 16;

pub const ALL_STATUS_NAMES: &[&str] = &[
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
];

pub fn code_name(code: i32) -> &'static str {
    ALL_STATUS_NAMES
        .get(code as usize)
        .copied()
        .unwrap_or("UNKNOWN")
}

pub fn code_by_name(name: &str) -> Option<i32> {
    ALL_STATUS_NAMES
        .iter()
        .position(|n| n.eq_ignore_ascii_case(name))
        .map(|i| i as i32)
}

pub fn code_for_http(http: i64) -> i32 {
    match http {
        400 => INVALID_ARGUMENT,
        401 => UNAUTHENTICATED,
        403 => PERMISSION_DENIED,
        404 => NOT_FOUND,
        409 => ALREADY_EXISTS,
        429 => RESOURCE_EXHAUSTED,
        499 => CANCELLED,
        501 => UNIMPLEMENTED,
        503 => UNAVAILABLE,
        504 => DEADLINE_EXCEEDED,
        c if (400..=499).contains(&c) => FAILED_PRECONDITION,
        c if (500..=599).contains(&c) => INTERNAL,
        _ => UNKNOWN,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcStatus {
    pub code: i32,
    pub message: String,
}

impl GrpcStatus {
    pub fn ok() -> Self {
        Self {
            code: OK,
            message: String::new(),
        }
    }

    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Percent-encodes non-printable/non-ASCII/`%` bytes and truncates to `MAX_STATUS_MESSAGE_BYTES`.
pub fn percent_encode_bounded(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_STATUS_MESSAGE_BYTES));
    for &byte in text.as_bytes() {
        let encoded_len = if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            1
        } else {
            3
        };
        if out.len() + encoded_len > MAX_STATUS_MESSAGE_BYTES {
            break;
        }
        if encoded_len == 1 {
            out.push(byte as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 3 <= bytes.len()
            && let Some(val) = text
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_timeout(value: &str) -> Option<Duration> {
    let value = value.trim();
    let unit = value.chars().last()?;
    let digits = &value[..value.len() - unit.len_utf8()];
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        'H' => Duration::from_secs(n.saturating_mul(3600)),
        'M' => Duration::from_secs(n.saturating_mul(60)),
        'S' => Duration::from_secs(n),
        'm' => Duration::from_millis(n),
        'u' => Duration::from_micros(n),
        'n' => Duration::from_nanos(n),
        _ => return None,
    })
}

pub fn frame_message(payload: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
    if payload.len() > DEFAULT_MAX_MESSAGE_SIZE {
        return Err(GrpcStatus::new(
            RESOURCE_EXHAUSTED,
            format!(
                "outgoing message size {} exceeds limit {}",
                payload.len(),
                DEFAULT_MAX_MESSAGE_SIZE
            ),
        ));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[derive(Default)]
pub struct MessageReader {
    buf: Vec<u8>,
    max_message_size: usize,
}

impl MessageReader {
    pub fn new(max_message_size: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_message_size,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, GrpcStatus> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let flag = self.buf[0];
        let len =
            u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        match flag {
            0 => {}
            1 => {
                return Err(GrpcStatus::new(
                    UNIMPLEMENTED,
                    "compressed gRPC messages are not supported",
                ));
            }
            other => {
                return Err(GrpcStatus::new(
                    INTERNAL,
                    format!("invalid gRPC compression flag {}", other),
                ));
            }
        }
        if len > self.max_message_size {
            return Err(GrpcStatus::new(
                RESOURCE_EXHAUSTED,
                format!(
                    "incoming message size {} exceeds limit {}",
                    len, self.max_message_size
                ),
            ));
        }
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        let payload = self.buf[5..5 + len].to_vec();
        self.buf.drain(..5 + len);
        Ok(Some(payload))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcRequestHead {
    pub path: String,
    pub timeout: Option<Duration>,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcDispatchReject {
    HttpStatus(&'static str, &'static str),
    Grpc(GrpcStatus),
}

pub fn is_grpc_content_type(ct: &str) -> bool {
    let base = ct.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("application/grpc")
        || base.eq_ignore_ascii_case("application/grpc+proto")
}

pub fn validate_grpc_request(headers: &[Header]) -> Result<GrpcRequestHead, GrpcDispatchReject> {
    let mut method: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut content_type: Option<&str> = None;
    let mut grpc_encoding: Option<&str> = None;
    let mut timeout: Option<Duration> = None;
    let mut metadata = HashMap::new();

    for (name, value) in headers {
        match name.as_str() {
            ":method" => method = Some(value.as_str()),
            ":path" => path = Some(value.as_str()),
            ":scheme" | ":authority" => {}
            "content-type" => content_type = Some(value.as_str()),
            "grpc-encoding" => grpc_encoding = Some(value.as_str()),
            "grpc-timeout" => {
                if let Some(d) = parse_timeout(value) {
                    timeout = Some(d);
                } else {
                    return Err(GrpcDispatchReject::Grpc(GrpcStatus::new(
                        INVALID_ARGUMENT,
                        "invalid grpc-timeout header",
                    )));
                }
            }
            "te" | "grpc-accept-encoding" | "user-agent" | "accept-encoding" => {}
            other => {
                // v1 omits `-bin` binary metadata headers cleanly.
                if other.starts_with(':') || other.ends_with("-bin") {
                    continue;
                }
                if !value.bytes().all(|b| b.is_ascii() && !b.is_ascii_control()) {
                    continue;
                }
                let key = other.to_ascii_lowercase();
                metadata
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push(',');
                        existing.push_str(value);
                    })
                    .or_insert_with(|| value.clone());
            }
        }
    }

    if method != Some("POST") {
        return Err(GrpcDispatchReject::HttpStatus(
            "405",
            "only POST is accepted for gRPC",
        ));
    }
    let Some(ct) = content_type else {
        return Err(GrpcDispatchReject::HttpStatus(
            "415",
            "missing content-type",
        ));
    };
    if !is_grpc_content_type(ct) {
        return Err(GrpcDispatchReject::HttpStatus(
            "415",
            "unsupported media type",
        ));
    }
    if let Some(enc) = grpc_encoding
        && !enc.eq_ignore_ascii_case("identity")
    {
        return Err(GrpcDispatchReject::Grpc(GrpcStatus::new(
            UNIMPLEMENTED,
            format!("unsupported grpc-encoding '{}'", enc),
        )));
    }
    let Some(p) = path else {
        return Err(GrpcDispatchReject::Grpc(GrpcStatus::new(
            UNIMPLEMENTED,
            "missing :path",
        )));
    };
    Ok(GrpcRequestHead {
        path: p.to_string(),
        timeout,
        metadata,
    })
}

pub const GRPC_INITIAL_HEADERS_HPACK: &[u8] =
    b"\x88\x0f\x10\x10application/grpc";
pub const GRPC_OK_TRAILERS_HPACK: &[u8] = b"\x00\x0bgrpc-status\x010";
pub const GRPC_OK_TRAILERS_ONLY_HPACK: &[u8] =
    b"\x88\x0f\x10\x10application/grpc\x00\x0bgrpc-status\x010";

pub fn send_initial_headers(resp: &H2Response) -> Result<(), Cancelled> {
    resp.send_preencoded_headers(GRPC_INITIAL_HEADERS_HPACK, false)
}

pub fn send_unary_ok_payload(
    resp: &H2Response,
    payload: &[u8],
    deadline: Option<std::time::Instant>,
) -> Result<(), bool> {
    if payload.len() > DEFAULT_MAX_MESSAGE_SIZE {
        return Err(false);
    }
    resp.send_preencoded_unary_grpc(
        GRPC_INITIAL_HEADERS_HPACK,
        payload,
        GRPC_OK_TRAILERS_HPACK,
        deadline,
    )
}

pub fn send_trailers(resp: &H2Response, status: &GrpcStatus) -> Result<(), Cancelled> {
    if status.code == OK && status.message.is_empty() {
        return resp.send_preencoded_trailers(GRPC_OK_TRAILERS_HPACK);
    }
    let code_str = status.code.to_string();
    if status.message.is_empty() {
        resp.send_trailers(&[("grpc-status", &code_str)])
    } else {
        let encoded = percent_encode_bounded(&status.message);
        resp.send_trailers(&[("grpc-status", &code_str), ("grpc-message", &encoded)])
    }
}

pub fn send_trailers_only(resp: &H2Response, status: &GrpcStatus) -> Result<(), Cancelled> {
    if status.code == OK && status.message.is_empty() {
        return resp.send_preencoded_headers(GRPC_OK_TRAILERS_ONLY_HPACK, true);
    }
    let code_str = status.code.to_string();
    if status.message.is_empty() {
        resp.send_headers(
            &[
                (":status", "200"),
                ("content-type", "application/grpc"),
                ("grpc-status", &code_str),
            ],
            true,
        )
    } else {
        let encoded = percent_encode_bounded(&status.message);
        resp.send_headers(
            &[
                (":status", "200"),
                ("content-type", "application/grpc"),
                ("grpc-status", &code_str),
                ("grpc-message", &encoded),
            ],
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_and_status_helpers_work() {
        assert_eq!(parse_timeout("2H"), Some(Duration::from_secs(7200)));
        assert_eq!(parse_timeout("5S"), Some(Duration::from_secs(5)));
        assert_eq!(parse_timeout("250m"), Some(Duration::from_millis(250)));
        assert_eq!(parse_timeout("400u"), Some(Duration::from_micros(400)));
        assert_eq!(parse_timeout("100n"), Some(Duration::from_nanos(100)));
        assert_eq!(parse_timeout("123456789S"), None);
        assert_eq!(parse_timeout("abc"), None);

        assert_eq!(code_by_name("not_found"), Some(NOT_FOUND));
        assert_eq!(code_for_http(404), NOT_FOUND);
        assert_eq!(code_for_http(409), ALREADY_EXISTS);
        assert_eq!(code_for_http(429), RESOURCE_EXHAUSTED);
        assert_eq!(code_for_http(418), FAILED_PRECONDITION);
        assert_eq!(code_for_http(502), INTERNAL);
        assert_eq!(code_for_http(200), UNKNOWN);

        let encoded = percent_encode_bounded("err 100% \u{20ac}");
        assert_eq!(encoded, "err 100%25 %E2%82%AC");
        assert_eq!(percent_decode(&encoded), "err 100% \u{20ac}");
    }

    #[test]
    fn frames_multiple_and_split_messages_and_rejects_compressed() {
        let m1 = frame_message(b"hello").unwrap();
        let m2 = frame_message(b"world!").unwrap();
        let mut wire = [m1, m2].concat();

        let mut reader = MessageReader::new(DEFAULT_MAX_MESSAGE_SIZE);
        for chunk in wire.chunks(3) {
            reader.push(chunk);
        }
        assert_eq!(reader.next_message().unwrap(), Some(b"hello".to_vec()));
        assert_eq!(reader.next_message().unwrap(), Some(b"world!".to_vec()));
        assert_eq!(reader.next_message().unwrap(), None);
        assert!(reader.is_empty());

        wire.clear();
        wire.push(1);
        wire.extend_from_slice(&4u32.to_be_bytes());
        wire.extend_from_slice(b"test");
        let mut r2 = MessageReader::new(DEFAULT_MAX_MESSAGE_SIZE);
        r2.push(&wire);
        assert_eq!(r2.next_message().unwrap_err().code, UNIMPLEMENTED);

        let mut r3 = MessageReader::new(8);
        r3.push(&frame_message(&[1; 12]).unwrap());
        assert_eq!(r3.next_message().unwrap_err().code, RESOURCE_EXHAUSTED);

        assert_eq!(
            GRPC_INITIAL_HEADERS_HPACK,
            crate::native::hpack::encode(&[(":status", "200"), ("content-type", "application/grpc")])
        );
        assert_eq!(
            GRPC_OK_TRAILERS_HPACK,
            crate::native::hpack::encode(&[("grpc-status", "0")])
        );
        assert_eq!(
            GRPC_OK_TRAILERS_ONLY_HPACK,
            crate::native::hpack::encode(&[
                (":status", "200"),
                ("content-type", "application/grpc"),
                ("grpc-status", "0"),
            ])
        );
    }
}
