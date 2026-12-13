use std::collections::HashMap;
use std::net::{IpAddr, TcpListener, TcpStream};
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::ir::Module;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
use crate::native::http::{
    format_error_response_bytes, write_http_response_head_with_cookies,
};
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
use crate::native::http_reactor::{
    ReactorFileBody, ReactorJobDispatch, ReactorWsUpgrade,
};
use crate::native::ws::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_MESSAGE_BYTES, WsConnState, build_ws_101_response,
    clamp_ws_limit, is_ws_upgrade_request, make_ws_101_preview_response, make_ws_conn_obj,
    validate_ws_upgrade_headers,
};
use crate::native::crypto::PasswordHashGate;
use crate::native::compress;
use crate::native::http::{
    HttpClientState, HttpStreamSpec, IpNet, MAX_BODY, MAX_CONFIG_BODY, MIN_CONFIG_BODY, MatchedParams,
    RateLimitDecision, RateLimitInfo,
    RateLimitRule, RouteEntry, RouterServerOptions, RouterState, StaticFileBody, StaticFileMeta,
    StaticFileOutcome, extract_raw_header_str, extract_response_stream_spec,
    format_503_response_bytes, format_stream_item_payload, header_key,
    http_client_bytes_request_checked, http_client_request_checked,
    http_client_request_with_timeout_checked, lookup_raw_query_param,
    make_http_client_obj, make_http_error, make_response_obj, make_response_with_body_obj,
    make_router_obj, make_stream_response_obj, resolve_client_ip, resolve_client_url,
    resolve_static_file_with_headers, route_prefix_matches, sanitize_request_id,
    write_http_chunked_response_head_with_cookies, write_http_response_bytes_with_cookies,
    write_http_response_ext_with_cookies,
};
use crate::native::http_forms::{
    cookie_with_bool, cookie_with_max_age, cookie_with_str, find_header_str,
    format_clear_cookie_header, format_set_cookie_header, lookup_raw_request_cookie,
    lookup_request_cookie, lookup_response_cookie, make_cookie_obj, multipart_fields_all,
    parse_multipart_form_ct, parse_raw_request_cookies_map, parse_request_cookies_map,
    parse_response_cookies_map, parse_urlencoded_form_all_ct, parse_urlencoded_form_ct,
    request_body_slice, response_with_set_cookie,
};

#[inline]
fn lookup_header_map(map: &OrderedMap, key: &str) -> Option<Obj> {
    let lower = if key.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(key.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(key)
    };
    map.get_str(&lower)
        .or_else(|| {
            map.entries.iter().find_map(|(k, v)| match k {
                MapKey::Str(ks) if ks.as_str().eq_ignore_ascii_case(key) => Some(v),
                _ => None,
            })
        })
        .and_then(|v| match v {
            MapVal::Obj(o) => Some(o.clone()),
            _ => None,
        })
}

#[inline]
fn request_header_str<'a>(rec: &'a StructData, name: &str) -> Option<std::borrow::Cow<'a, str>> {
    match rec.raw_obj(3) {
        Obj::DeferredField(df) => {
            if let Some(raw) = df.as_raw_http_headers() {
                return extract_raw_header_str(raw, name);
            }
            match df.value() {
                Obj::Map(m) => find_header_str(m.as_ref(), name).map(std::borrow::Cow::Borrowed),
                _ => None,
            }
        }
        Obj::Map(m) => find_header_str(m.as_ref(), name).map(std::borrow::Cow::Borrowed),
        _ => None,
    }
}

#[inline]
fn request_content_type<'a>(rec: &'a StructData) -> Option<std::borrow::Cow<'a, str>> {
    request_header_str(rec, "content-type")
}

fn insert_rate_limit_headers(hdrs: &mut OrderedMap, info: RateLimitInfo) {
    for (k, v) in [
        ("x-ratelimit-limit", info.limit.to_string()),
        ("x-ratelimit-remaining", info.remaining.to_string()),
        ("x-ratelimit-reset", info.reset_secs.to_string()),
    ] {
        if lookup_header_map(hdrs, k).is_none() {
            hdrs.set(MapKey::Str(header_key(k)), MapVal::Obj(Obj::str(&v)));
        }
    }
}

fn build_static_headers(
    content_type: Option<&str>,
    meta: &StaticFileMeta,
    content_range: Option<String>,
) -> OrderedMap {
    let mut headers = OrderedMap::with_capacity(6);
    if let Some(ct) = content_type {
        headers.set(
            MapKey::Str(header_key("content-type")),
            MapVal::Obj(Obj::str(ct)),
        );
    }
    headers.set(
        MapKey::Str(header_key("etag")),
        MapVal::Obj(Obj::str(&meta.etag)),
    );
    if let Some(ref lm) = meta.last_modified {
        headers.set(
            MapKey::Str(header_key("last-modified")),
            MapVal::Obj(Obj::str(lm)),
        );
    }
    headers.set(
        MapKey::Str(header_key("accept-ranges")),
        MapVal::Obj(Obj::str("bytes")),
    );
    if let Some(cr) = content_range {
        headers.set(
            MapKey::Str(header_key("content-range")),
            MapVal::Obj(Obj::str(&cr)),
        );
    }
    headers
}

fn accepts_gzip(accept_encoding: Option<&str>) -> bool {
    let Some(raw) = accept_encoding else {
        return false;
    };
    for item in raw.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            let mut rejected = false;
            for param in parts {
                let p = param.trim();
                if let Some(qval) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                    && let Ok(q) = qval.trim().parse::<f32>()
                    && q == 0.0
                {
                    rejected = true;
                }
            }
            if !rejected {
                return true;
            }
        }
    }
    false
}

fn is_compressible_content_type(ct: &str) -> bool {
    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    media.starts_with("text/")
        || matches!(
            media.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "image/svg+xml"
                | "application/xhtml+xml"
        )
        || media.ends_with("+json")
        || media.ends_with("+xml")
}

fn make_compressed_response(
    status: i64,
    body: &str,
    headers: Option<&OrderedMap>,
    set_cookies: Vec<Obj>,
) -> Option<(Vec<u8>, OrderedMap, Vec<Obj>)> {
    if status == 204 || status == 304 || (100..200).contains(&status) || body.len() < 256 {
        return None;
    }
    let hdrs_ref = headers?;
    if lookup_header_map(hdrs_ref, "content-encoding").is_some() {
        return None;
    }
    let ct_obj = lookup_header_map(hdrs_ref, "content-type")?;
    let Obj::Str(ct_str) = ct_obj else {
        return None;
    };
    if !is_compressible_content_type(ct_str.as_str()) {
        return None;
    }
    let gz = compress::gzip_compress(body.as_bytes());
    if gz.len() >= body.len() {
        return None;
    }
    let mut new_hdrs = hdrs_ref.clone();
    new_hdrs.set(
        MapKey::Str(header_key("content-encoding")),
        MapVal::Obj(Obj::str("gzip")),
    );
    match lookup_header_map(&new_hdrs, "vary") {
        Some(Obj::Str(existing)) => {
            let s = existing.as_str();
            if s.trim() != "*"
                && !s
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("accept-encoding"))
            {
                new_hdrs.set(
                    MapKey::Str(header_key("vary")),
                    MapVal::Obj(Obj::str(format!("{}, Accept-Encoding", s))),
                );
            }
        }
        _ => {
            new_hdrs.set(
                MapKey::Str(header_key("vary")),
                MapVal::Obj(Obj::str("Accept-Encoding")),
            );
        }
    }
    Some((gz, new_hdrs, set_cookies))
}

fn make_response_with_headers(status: i64, body: Obj, headers: OrderedMap) -> Obj {
    let mut s = StructData::new(SCHEMA_HTTP_RESPONSE, 1, 2);
    s.set_scalar(0, status as u64);
    s.set_obj(0, body);
    s.set_obj(1, Obj::Map(Arc::new(headers)));
    Obj::Record(Arc::new(s))
}
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
use crate::native::http::{
    HttpStreamKind, ReadHttpError, append_http_chunk, write_error_response,
    write_http_file_response_with_cookies,
};
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
use crate::native::ws::drive_ws_connection_blocking;
use crate::vm::exec_cold::err_msg;
use crate::vm::string::VmString;
use crate::vm::value::{
    FxBuildHasher, ListStorage, MapKey, MapVal, Obj, OrderedMap, SCHEMA_HTTP_CLIENT,
    SCHEMA_HTTP_REQUEST, SCHEMA_HTTP_RESPONSE, SCHEMA_HTTP_ROUTER, StructData,
};
use crate::vm::{ExecResult, Permissions, RuntimeError, Vm};

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_MAX_KEEPALIVE_REQUESTS: usize = 100;

struct HttpServerConfig {
    workers: usize,
    idle_timeout: Duration,
    header_timeout: Duration,
    body_timeout: Duration,
    max_conns_per_ip: usize,
    max_body: usize,
    #[cfg_attr(
        not(any(
            target_os = "macos",
            target_os = "ios",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )),
        allow(dead_code)
    )]
    max_conns: usize,
    trusted_proxies: Vec<IpNet>,
}

fn resolve_duration_ms<F: Fn(&str) -> Option<String>>(
    get_env: &F,
    var: &str,
    router_ms: Option<u64>,
    min_ms: u64,
    max_ms: u64,
    default: Duration,
) -> Duration {
    if let Some(val) = get_env(var)
        && let Ok(ms) = val.trim().parse::<u64>()
    {
        return Duration::from_millis(ms.clamp(min_ms, max_ms));
    }
    if let Some(ms) = router_ms {
        return Duration::from_millis(ms.clamp(min_ms, max_ms));
    }
    default
}

impl HttpServerConfig {
    fn resolve_for(opts: &RouterServerOptions, permissions: &Permissions) -> Self {
        Self::resolve_with_env(opts, |k| {
            if permissions.is_env_allowed(k) {
                std::env::var(k).ok()
            } else {
                None
            }
        })
    }

    fn resolve_with_env<F: Fn(&str) -> Option<String>>(
        opts: &RouterServerOptions,
        get_env: F,
    ) -> Self {
        let default_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(8);
        let workers = get_env("CONDUIT_HTTP_WORKERS")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .or(opts.workers)
            .map(|n| n.clamp(1, 256))
            .unwrap_or(default_workers);
        let max_conns_per_ip = get_env("CONDUIT_HTTP_MAX_CONNS_PER_IP")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .or(opts.max_conns_per_ip)
            .unwrap_or_else(|| (workers / 2).max(4));
        let default_max_conns = (workers * 128).clamp(512, 8192);
        let max_conns = get_env("CONDUIT_HTTP_MAX_CONNS")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(16, 65_536))
            .unwrap_or(default_max_conns);
        let max_body = get_env("CONDUIT_HTTP_MAX_BODY")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .or(opts.max_body_bytes)
            .map(|n| n.clamp(MIN_CONFIG_BODY, MAX_CONFIG_BODY))
            .unwrap_or(MAX_BODY);
        let trusted_proxies = match get_env("CONDUIT_HTTP_TRUSTED_PROXIES") {
            Some(raw) => raw.split(',').filter_map(IpNet::parse).collect(),
            None => opts
                .trusted_proxies
                .iter()
                .filter_map(|s| IpNet::parse(s))
                .collect(),
        };
        Self {
            workers,
            idle_timeout: resolve_duration_ms(
                &get_env,
                "CONDUIT_HTTP_IDLE_TIMEOUT_MS",
                opts.idle_timeout_ms,
                100,
                300_000,
                DEFAULT_IDLE_TIMEOUT,
            ),
            header_timeout: resolve_duration_ms(
                &get_env,
                "CONDUIT_HTTP_HEADER_TIMEOUT_MS",
                opts.header_timeout_ms,
                500,
                300_000,
                DEFAULT_HEADER_TIMEOUT,
            ),
            body_timeout: resolve_duration_ms(
                &get_env,
                "CONDUIT_HTTP_BODY_TIMEOUT_MS",
                opts.body_timeout_ms,
                500,
                600_000,
                DEFAULT_BODY_TIMEOUT,
            ),
            max_conns_per_ip,
            max_body,
            max_conns,
            trusted_proxies,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum IpBucket {
    LoopbackV4,
    LoopbackV6,
    V4([u8; 4]),
    /// IPv6 clients grouped by /64 prefix to prevent trivial address rotation within a subnet.
    V6Prefix([u8; 8]),
}

pub(crate) struct IpConnLimiter {
    counts: Mutex<HashMap<IpBucket, usize, FxBuildHasher>>,
    max_remote_per_ip: usize,
    max_loopback_per_ip: usize,
    trusted_proxies: Vec<IpNet>,
}

pub(crate) struct IpConnPermit {
    limiter: Arc<IpConnLimiter>,
    bucket: Option<IpBucket>,
}

impl IpConnLimiter {
    #[cfg(test)]
    fn new(workers: usize) -> Arc<Self> {
        Self::with_config(workers, (workers / 2).max(4), Vec::new())
    }

    pub(crate) fn with_config(
        workers: usize,
        max_remote_per_ip: usize,
        trusted_proxies: Vec<IpNet>,
    ) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::with_hasher(FxBuildHasher)),
            max_remote_per_ip,
            max_loopback_per_ip: (workers * 4).max(32),
            trusted_proxies,
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, raw_ip: IpAddr) -> Option<IpConnPermit> {
        let ip = raw_ip.to_canonical();
        if !ip.is_loopback()
            && (self.max_remote_per_ip == 0
                || self.trusted_proxies.iter().any(|net| net.contains(ip)))
        {
            return Some(IpConnPermit {
                limiter: Arc::clone(self),
                bucket: None,
            });
        }
        let (bucket, limit) = match ip {
            IpAddr::V4(v4) if v4.is_loopback() => (IpBucket::LoopbackV4, self.max_loopback_per_ip),
            IpAddr::V4(v4) => (IpBucket::V4(v4.octets()), self.max_remote_per_ip),
            IpAddr::V6(v6) if v6.is_loopback() => (IpBucket::LoopbackV6, self.max_loopback_per_ip),
            IpAddr::V6(v6) => {
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&v6.octets()[..8]);
                (IpBucket::V6Prefix(prefix), self.max_remote_per_ip)
            }
        };
        let mut guard = self.counts.lock().ok()?;
        let entry = guard.entry(bucket).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        Some(IpConnPermit {
            limiter: Arc::clone(self),
            bucket: Some(bucket),
        })
    }
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        let Some(bucket) = self.bucket else {
            return;
        };
        if let Ok(mut guard) = self.limiter.counts.lock()
            && let Some(count) = guard.get_mut(&bucket)
        {
            if *count <= 1 {
                guard.remove(&bucket);
            } else {
                *count -= 1;
            }
        }
    }
}

pub(crate) fn send_503_nonblocking(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(true);
    let _ = std::io::Write::write_all(
        &mut stream,
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\nRetry-After: 1\r\nConnection: close\r\n\r\nService Unavailable",
    );
}

pub(crate) fn is_fatal_accept_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::InvalidInput {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(9 | 22)) {
        // EBADF (9), EINVAL (22)
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10009 | 10022 | 10038)) {
        // WSAEBADF, WSAEINVAL, WSAENOTSOCK
        return true;
    }
    false
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub const HTTP_TEXT: u8 = 0;
pub const HTTP_HTML: u8 = 1;
pub const HTTP_JSON: u8 = 2;
pub const HTTP_RESPONSE: u8 = 3;
pub const HTTP_ROUTER: u8 = 4;
pub const HTTP_ROUTE_GET: u8 = 5;
pub const HTTP_ROUTE_POST: u8 = 6;
pub const HTTP_ROUTE_PUT: u8 = 7;
pub const HTTP_ROUTE_DELETE: u8 = 8;
pub const HTTP_DISPATCH: u8 = 9;
pub const HTTP_SERVE: u8 = 10;
pub const HTTP_GET: u8 = 11;
pub const HTTP_POST: u8 = 12;
pub const HTTP_REQUEST: u8 = 13;
pub const HTTP_REQUEST_TIMEOUT: u8 = 14;
pub const HTTP_ROUTE_PATCH: u8 = 15;
pub const HTTP_ROUTE_OPTIONS: u8 = 16;
pub const HTTP_ROUTE_HEAD: u8 = 17;
pub const HTTP_ROUTE_ANY: u8 = 18;
pub const HTTP_ROUTE_BEFORE: u8 = 19;
pub const HTTP_ROUTE_AFTER: u8 = 20;
pub const HTTP_GET_BYTES: u8 = 21;
pub const HTTP_REQUEST_BYTES: u8 = 22;
pub const HTTP_STOP: u8 = 23;
pub const HTTP_ROUTE_TYPED_BODY: u8 = 24;
pub const HTTP_ROUTE_GROUP_BEFORE: u8 = 25;
pub const HTTP_ROUTE_GROUP_AFTER: u8 = 26;
pub const HTTP_ROUTE_STATIC: u8 = 27;
pub const HTTP_ROUTE_CORS: u8 = 28;
pub const HTTP_OK_JSON: u8 = 29;
pub const HTTP_STATUS_JSON: u8 = 30;
pub const HTTP_REDIRECT: u8 = 31;
pub const HTTP_NO_CONTENT: u8 = 32;
pub const HTTP_REQ_HEADER: u8 = 33;
pub const HTTP_REQ_PARAM: u8 = 34;
pub const HTTP_REQ_QUERY_PARAM: u8 = 35;
pub const HTTP_GET_JSON: u8 = 36;
pub const HTTP_POST_JSON: u8 = 37;
pub const HTTP_ROUTE_GUARD: u8 = 38;
pub const HTTP_ROUTE_TYPED_QUERY: u8 = 39;
pub const HTTP_ROUTE_AUTO_RESP: u8 = 40;
pub const HTTP_CLIENT_NEW: u8 = 41;
pub const HTTP_CLIENT_HEADER: u8 = 42;
pub const HTTP_CLIENT_TIMEOUT: u8 = 43;
pub const HTTP_CLIENT_BASE_URL: u8 = 44;
pub const HTTP_CLIENT_REQUEST: u8 = 45;
pub const HTTP_CLIENT_GET_JSON: u8 = 46;
pub const HTTP_CLIENT_POST_JSON: u8 = 47;
pub const HTTP_CLIENT_CLOSE: u8 = 48;
pub const HTTP_CLIENT_POOL_STATS: u8 = 49;
pub const HTTP_ROUTE_ON_START: u8 = 50;
pub const HTTP_ROUTE_ON_STOP: u8 = 51;
pub const HTTP_CLIENT_DENY_PRIVATE: u8 = 52;
pub const HTTP_ROUTER_WORKERS: u8 = 53;
pub const HTTP_ROUTER_TIMEOUTS: u8 = 54;
pub const HTTP_ROUTER_MAX_CONNS_PER_IP: u8 = 55;
pub const HTTP_ROUTER_TRUSTED_PROXIES: u8 = 56;
pub const HTTP_COOKIE_NEW: u8 = 57;
pub const HTTP_COOKIE_PATH: u8 = 58;
pub const HTTP_COOKIE_DOMAIN: u8 = 59;
pub const HTTP_COOKIE_MAX_AGE: u8 = 60;
pub const HTTP_COOKIE_HTTP_ONLY: u8 = 61;
pub const HTTP_COOKIE_SECURE: u8 = 62;
pub const HTTP_COOKIE_SAME_SITE: u8 = 63;
pub const HTTP_RESP_SET_COOKIE: u8 = 64;
pub const HTTP_RESP_CLEAR_COOKIE: u8 = 65;
pub const HTTP_RESP_COOKIES: u8 = 66;
pub const HTTP_RESP_COOKIE: u8 = 67;
pub const HTTP_REQ_COOKIES: u8 = 68;
pub const HTTP_REQ_COOKIE: u8 = 69;
pub const HTTP_REQ_FORM: u8 = 70;
pub const HTTP_REQ_FORM_ALL: u8 = 71;
pub const HTTP_REQ_MULTIPART: u8 = 72;
pub const HTTP_MULTIPART_FIELDS_ALL: u8 = 73;
pub const HTTP_ROUTER_RATE_LIMIT: u8 = 74;
pub const HTTP_ROUTER_COMPRESS: u8 = 75;
pub const HTTP_ROUTER_METRICS: u8 = 76;
pub const HTTP_ROUTER_REQUEST_ID: u8 = 77;
pub const HTTP_ROUTER_ACCESS_LOG: u8 = 78;
pub const HTTP_SSE: u8 = 79;
pub const HTTP_STREAM: u8 = 80;
pub const HTTP_ROUTE_WS: u8 = 81;
pub const HTTP_ROUTER_WS_LIMITS: u8 = 82;
pub const HTTP_ROUTER_WS_PROTOCOLS: u8 = 83;
pub const HTTP_CLIENT_PIN_SHA256: u8 = 84;
pub const HTTP_ROUTER_MAX_BODY: u8 = 85;

struct HttpInFlightGuard(bool);

impl Drop for HttpInFlightGuard {
    fn drop(&mut self) {
        if self.0 {
            crate::native::metrics::http_in_flight_dec();
        }
    }
}

fn attach_response_observability(
    hdrs: &mut OrderedMap,
    cors_origin: Option<&str>,
    rl: Option<RateLimitInfo>,
    request_id: Option<&str>,
) {
    if let Some(origin) = cors_origin {
        hdrs.set(
            MapKey::Str(header_key("access-control-allow-origin")),
            MapVal::Obj(Obj::str(origin)),
        );
    }
    if let Some(info) = rl {
        insert_rate_limit_headers(hdrs, info);
    }
    if let Some(rid) = request_id
        && lookup_header_map(hdrs, "x-request-id").is_none()
    {
        hdrs.set(
            MapKey::Str(header_key("x-request-id")),
            MapVal::Obj(Obj::str(rid)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn record_http_observability(
    metrics_enabled: bool,
    access_log_enabled: bool,
    started_at: Option<std::time::Instant>,
    method: &str,
    route_label: &str,
    raw_path: &str,
    status: i64,
    wire_bytes: u64,
    request_id: Option<&str>,
    peer_ip: Option<IpAddr>,
) {
    let elapsed = started_at.map(|t| t.elapsed());
    if metrics_enabled {
        crate::native::metrics::record_http_request(
            method,
            route_label,
            status,
            elapsed.map_or(0.0, |d| d.as_secs_f64()),
        );
    }
    if access_log_enabled {
        let remote_ip = peer_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".to_string());
        crate::native::log::emit_access_log(
            method,
            raw_path,
            status,
            elapsed.map_or(0.0, |d| d.as_secs_f64() * 1000.0),
            wire_bytes,
            request_id,
            &remote_ip,
        );
    }
}

pub static SIGNAL_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_os_signal(_sig: i32) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
pub fn install_signal_handlers() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // SAFETY: `on_os_signal` is an async-signal-safe `extern "C"` function that only performs an atomic store.
    unsafe {
        signal(2, on_os_signal);
        signal(15, on_os_signal);
    }
}

#[cfg(windows)]
pub fn install_signal_handlers() {
    type HandlerRoutine = unsafe extern "system" fn(ctrl_type: u32) -> i32;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: i32) -> i32;
    }
    unsafe extern "system" fn on_ctrl(ctrl_type: u32) -> i32 {
        match ctrl_type {
            0 | 1 | 2 | 5 | 6 => {
                SIGNAL_STOP.store(true, Ordering::SeqCst);
                1
            }
            _ => 0,
        }
    }
    // SAFETY: `on_ctrl` has the Windows `HandlerRoutine` ABI and only sets an atomic flag.
    unsafe {
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
}

#[cfg(not(any(unix, windows)))]
pub fn install_signal_handlers() {}

pub(crate) fn wake_socket_addr(mut addr: std::net::SocketAddr) {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        });
    }
    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_http_listener(
    module: Arc<Module>,
    routers: Vec<RouterState>,
    http_clients: Vec<HttpClientState>,
    db_pools: Vec<crate::vm::DbPoolSlot>,
    db_pool_free: Vec<usize>,
    spawn_tracker: Arc<crate::vm::SpawnTracker>,
    script_args: Option<Vec<String>>,
    permissions: Arc<Permissions>,
    password_hash_gate: Option<Arc<PasswordHashGate>>,
    rid: usize,
    listener: TcpListener,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    watch_signals: bool,
) {
    serve_http_listener_with_grpc(
        module,
        routers,
        http_clients,
        db_pools,
        db_pool_free,
        spawn_tracker,
        script_args,
        permissions,
        password_hash_gate,
        rid,
        listener,
        stop_flag,
        watch_signals,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_http_listener_with_grpc(
    module: Arc<Module>,
    routers: Vec<RouterState>,
    http_clients: Vec<HttpClientState>,
    db_pools: Vec<crate::vm::DbPoolSlot>,
    db_pool_free: Vec<usize>,
    spawn_tracker: Arc<crate::vm::SpawnTracker>,
    script_args: Option<Vec<String>>,
    permissions: Arc<Permissions>,
    password_hash_gate: Option<Arc<PasswordHashGate>>,
    rid: usize,
    listener: TcpListener,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    watch_signals: bool,
    grpc: Option<Arc<crate::vm::exec_grpc::GrpcServerState>>,
) {
    let bound_addr = listener.local_addr().ok();
    if let Some(local) = bound_addr
        && let Ok(mut guard) = routers[rid].listen_addr.lock()
    {
        *guard = Some(local);
    }
    stop_flag.store(false, Ordering::Release);
    if watch_signals {
        SIGNAL_STOP.store(false, Ordering::Release);
        install_signal_handlers();
    }
    let cfg = HttpServerConfig::resolve_for(&routers[rid].server_opts, &permissions);
    let server_cancel = routers[rid].ensure_active_cancel_token(&stop_flag);
    serve_http_listener_impl(
        module,
        routers.clone(),
        http_clients,
        db_pools,
        db_pool_free,
        spawn_tracker,
        server_cancel.clone(),
        script_args,
        permissions,
        password_hash_gate,
        rid,
        listener,
        bound_addr,
        stop_flag,
        watch_signals,
        cfg,
        grpc,
    );
    server_cancel.cancel();
    if let Ok(mut guard) = routers[rid].listen_addr.lock() {
        *guard = None;
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn dispatch_one_reactor_job(
    vm: &mut Vm,
    module: &Module,
    rid: usize,
    peer_ip: IpAddr,
    req_obj: Obj,
    head_only: bool,
    keep_alive: bool,
) -> (
    Vec<u8>,
    Option<ReactorFileBody>,
    Option<HttpStreamSpec>,
    Option<ReactorWsUpgrade>,
    bool,
) {
    let dispatched =
        match vm.dispatch_router_request_with_peer(module, 0, 0, rid, Some(peer_ip), req_obj, true)
        {
        Ok(d) => d,
        Err(err) => {
            let metrics_on = vm
                .host
                .routers
                .get(rid)
                .is_some_and(|r| r.metrics_path.is_some());
            if let Some(secs) = err.retry_after_secs() {
                if metrics_on {
                    crate::native::metrics::record_http_rejected("overload");
                }
                return (format_503_response_bytes(secs), None, None, None, false);
            }
            if metrics_on {
                crate::native::metrics::record_http_rejected("handler_error");
            }
            return (
                format_error_response_bytes(500, "Internal Server Error"),
                None,
                None,
                None,
                false,
            );
        }
    };
    match dispatched {
        DispatchedHttpResponse::Obj(resp_obj) => {
            let Ok((status, body, headers)) = vm.extract_response_fields(&resp_obj) else {
                return (
                    format_error_response_bytes(500, "Internal Server Error"),
                    None,
                    None,
                    None,
                    false,
                );
            };
            let extra_cookies = vm.extract_response_set_cookies(&resp_obj);
            let mut out = Vec::with_capacity(256 + body.len());
            if write_http_response_ext_with_cookies(
                &mut out,
                status,
                body,
                headers,
                extra_cookies,
                keep_alive,
                head_only,
            )
            .is_err()
            {
                return (
                    format_error_response_bytes(500, "Internal Server Error"),
                    None,
                    None,
                    None,
                    false,
                );
            }
            (out, None, None, None, keep_alive)
        }
        DispatchedHttpResponse::CompressedObj {
            status,
            body,
            headers,
            set_cookies,
        } => {
            let mut out = Vec::with_capacity(256 + body.len());
            if write_http_response_bytes_with_cookies(
                &mut out,
                status,
                &body,
                Some(&headers),
                &set_cookies,
                keep_alive,
                head_only,
            )
            .is_err()
            {
                return (
                    format_error_response_bytes(500, "Internal Server Error"),
                    None,
                    None,
                    None,
                    false,
                );
            }
            (out, None, None, None, keep_alive)
        }
        DispatchedHttpResponse::StaticFile {
            status,
            headers,
            set_cookies,
            file,
            len,
        } => {
            let file_body = if head_only || len == 0 {
                None
            } else {
                let Some(file) = file else {
                    return (
                        format_error_response_bytes(500, "Internal Server Error"),
                        None,
                        None,
                        None,
                        false,
                    );
                };
                Some(ReactorFileBody {
                    file,
                    remaining: len,
                })
            };
            let mut out = Vec::with_capacity(256);
            if write_http_response_head_with_cookies(
                &mut out,
                status,
                len,
                Some(&headers),
                &set_cookies,
                keep_alive,
            )
            .is_err()
            {
                return (
                    format_error_response_bytes(500, "Internal Server Error"),
                    None,
                    None,
                    None,
                    false,
                );
            }
            (out, file_body, None, None, keep_alive)
        }
        DispatchedHttpResponse::Stream {
            status,
            headers,
            set_cookies,
            stream,
        } => {
            let mut out = Vec::with_capacity(256);
            if write_http_chunked_response_head_with_cookies(
                &mut out,
                status,
                Some(&headers),
                &set_cookies,
            )
            .is_err()
            {
                stream.channel.close();
                return (
                    format_error_response_bytes(500, "Internal Server Error"),
                    None,
                    None,
                    None,
                    false,
                );
            }
            if head_only {
                stream.channel.close();
                return (out, None, None, None, false);
            }
            (out, None, Some(stream), None, false)
        }
        DispatchedHttpResponse::WsUpgrade { head_101, state } => {
            (head_101, None, None, Some(ReactorWsUpgrade { state }), false)
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
))]
#[allow(clippy::too_many_arguments)]
fn serve_http_listener_impl(
    module: Arc<Module>,
    routers: Vec<RouterState>,
    http_clients: Vec<HttpClientState>,
    db_pools: Vec<crate::vm::DbPoolSlot>,
    db_pool_free: Vec<usize>,
    spawn_tracker: Arc<crate::vm::SpawnTracker>,
    server_cancel: crate::vm::CancelToken,
    script_args: Option<Vec<String>>,
    permissions: Arc<Permissions>,
    password_hash_gate: Option<Arc<PasswordHashGate>>,
    rid: usize,
    listener: TcpListener,
    bound_addr: Option<std::net::SocketAddr>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    watch_signals: bool,
    cfg: HttpServerConfig,
    grpc: Option<Arc<crate::vm::exec_grpc::GrpcServerState>>,
) {
    use crate::native::http_reactor::{
        H2HandoffFn, ReactorConfig, ReactorJob, ReactorResponse, ReactorWakePair,
        run_http_reactor_with_h2,
    };

    let workers = cfg.workers;
    let mut routers = routers;
    if let Some(router) = routers.get_mut(rid) {
        router.trusted_nets = cfg.trusted_proxies.clone();
    }
    let metrics_enabled = routers.get(rid).is_some_and(|r| r.metrics_path.is_some());
    let ip_limiter = IpConnLimiter::with_config(workers, cfg.max_conns_per_ip, cfg.trusted_proxies);
    let reactor_cfg = ReactorConfig {
        idle_timeout: cfg.idle_timeout,
        header_timeout: cfg.header_timeout,
        body_timeout: cfg.body_timeout,
        write_timeout: Duration::from_secs(30),
        max_conns: cfg.max_conns,
        max_keepalive_requests: HTTP_MAX_KEEPALIVE_REQUESTS,
        max_body: cfg.max_body,
        metrics_enabled,
    };
    let Ok(wake_pair) = ReactorWakePair::new() else {
        return;
    };
    let mut job_txs = Vec::with_capacity(workers);
    let mut job_rxs = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (tx, rx) = mpsc::sync_channel::<ReactorJob>(8);
        job_txs.push(tx);
        job_rxs.push(rx);
    }
    let job_dispatch = ReactorJobDispatch::new(job_txs);
    let (res_tx, res_rx) = mpsc::channel::<ReactorResponse>();

    std::thread::scope(|scope| {
        for job_rx in job_rxs {
            let res_tx = res_tx.clone();
            let waker = wake_pair.waker();
            let routers = routers.clone();
            let http_clients = http_clients.clone();
            let db_pools = db_pools.clone();
            let db_pool_free = db_pool_free.clone();
            let spawn_tracker = Arc::clone(&spawn_tracker);
            let worker_cancel = server_cancel.clone();
            let mod_worker = Arc::clone(&module);
            let script_args = script_args.clone();
            let worker_perms = Arc::clone(&permissions);
            let worker_hash_gate = password_hash_gate.clone();
            scope.spawn(move || {
                let mut worker_vm = Vm::new();
                worker_vm.script_args = script_args;
                worker_vm.host.routers = routers;
                worker_vm.host.http_clients = http_clients;
                worker_vm.host.db_pools = db_pools;
                worker_vm.host.db_pool_free = db_pool_free;
                worker_vm.host.spawn_tracker = spawn_tracker;
                worker_vm.host.cancel_token = worker_cancel;
                worker_vm.host.shared_module = Some(Arc::clone(&mod_worker));
                worker_vm.host.permissions = worker_perms;
                worker_vm.host.password_hash_gate = worker_hash_gate;
                while let Ok(job) = job_rx.recv() {
                    let conn_id = job.conn_id;
                    let peer_ip = job.peer_ip;
                    let head_only = job.head_only;
                    let keep_alive = job.keep_alive;
                    let req_obj = job.raw.into_request_obj();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        dispatch_one_reactor_job(
                            &mut worker_vm,
                            &mod_worker,
                            rid,
                            peer_ip,
                            req_obj,
                            head_only,
                            keep_alive,
                        )
                    }));
                    let (bytes, file_body, stream_body, ws_upgrade, keep_alive) = match result {
                        Ok(tuple) => tuple,
                        Err(_) => {
                            eprintln!("[http] worker recovered from request panic");
                            worker_vm.frame_depth = 0;
                            let obj_len = worker_vm.objs.len();
                            worker_vm.clear_obj_range(0, obj_len);
                            (
                                format_error_response_bytes(500, "Internal Server Error"),
                                None,
                                None,
                                None,
                                false,
                            )
                        }
                    };
                    let _ = res_tx.send(ReactorResponse {
                        conn_id,
                        bytes,
                        file_body,
                        stream_body,
                        ws_upgrade,
                        keep_alive,
                    });
                    waker.wake();
                    crate::vm::exec_map::flush_stdout();
                }
            });
        }
        drop(res_tx);

        let watch_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = if watch_signals {
            let watch_stop = Arc::clone(&stop_flag);
            let watch_done_flag = Arc::clone(&watch_done);
            let watch_waker = wake_pair.waker();
            let watch_cancel = server_cancel.clone();
            Some(scope.spawn(move || {
                while !watch_done_flag.load(Ordering::Acquire)
                    && !watch_stop.load(Ordering::Acquire)
                {
                    if SIGNAL_STOP.load(Ordering::Acquire) {
                        watch_cancel.cancel();
                        watch_stop.store(true, Ordering::Release);
                        watch_waker.wake();
                        if let Some(wake_addr) = bound_addr {
                            wake_socket_addr(wake_addr);
                        }
                        break;
                    }
                    std::thread::park_timeout(Duration::from_millis(50));
                }
            }))
        } else {
            None
        };

        let h2_handoff: Option<H2HandoffFn<IpConnPermit>> = grpc.map(|g| {
            Box::new(move |stream, trailing, peer_ip, permit| {
                g.handoff_h2_connection(stream, trailing, peer_ip, permit);
            }) as H2HandoffFn<IpConnPermit>
        });

        run_http_reactor_with_h2(
            listener,
            Arc::clone(&stop_flag),
            server_cancel.clone(),
            reactor_cfg,
            |ip| {
                let permit = ip_limiter.try_acquire(ip);
                if permit.is_none() && metrics_enabled {
                    crate::native::metrics::record_http_rejected("max_conns_per_ip");
                }
                permit
            },
            send_503_nonblocking,
            is_fatal_accept_error,
            job_dispatch,
            res_rx,
            wake_pair,
            h2_handoff,
        );
        server_cancel.cancel();

        if let Some(w) = watcher {
            watch_done.store(true, Ordering::Release);
            w.thread().unpark();
        }
    });
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
#[allow(clippy::too_many_arguments)]
fn serve_http_listener_impl(
    module: Arc<Module>,
    routers: Vec<RouterState>,
    http_clients: Vec<HttpClientState>,
    db_pools: Vec<crate::vm::DbPoolSlot>,
    db_pool_free: Vec<usize>,
    spawn_tracker: Arc<crate::vm::SpawnTracker>,
    server_cancel: crate::vm::CancelToken,
    script_args: Option<Vec<String>>,
    permissions: Arc<Permissions>,
    password_hash_gate: Option<Arc<PasswordHashGate>>,
    rid: usize,
    listener: TcpListener,
    bound_addr: Option<std::net::SocketAddr>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    watch_signals: bool,
    cfg: HttpServerConfig,
    grpc: Option<Arc<crate::vm::exec_grpc::GrpcServerState>>,
) {
    let workers = cfg.workers;
    let mut routers = routers;
    if let Some(router) = routers.get_mut(rid) {
        router.trusted_nets = cfg.trusted_proxies.clone();
    }
    let idle_timeout = cfg.idle_timeout;
    let header_timeout = cfg.header_timeout;
    let body_timeout = cfg.body_timeout;
    let max_body = cfg.max_body;
    let ip_limiter = IpConnLimiter::with_config(workers, cfg.max_conns_per_ip, cfg.trusted_proxies);
    struct SharedConnQueue {
        buf: std::collections::VecDeque<(TcpStream, IpConnPermit)>,
        closed: bool,
    }

    let queue_cap = workers.saturating_mul(8).max(8);
    let conn_queue = Arc::new((
        Mutex::new(SharedConnQueue {
            buf: std::collections::VecDeque::with_capacity(queue_cap),
            closed: false,
        }),
        std::sync::Condvar::new(),
    ));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let queue = Arc::clone(&conn_queue);
            let routers = routers.clone();
            let http_clients = http_clients.clone();
            let db_pools = db_pools.clone();
            let db_pool_free = db_pool_free.clone();
            let spawn_tracker = Arc::clone(&spawn_tracker);
            let worker_cancel = server_cancel.clone();
            let mod_worker = Arc::clone(&module);
            let script_args = script_args.clone();
            let worker_perms = Arc::clone(&permissions);
            let worker_hash_gate = password_hash_gate.clone();
            let worker_grpc = grpc.clone();
            scope.spawn(move || {
                let mut worker_vm = Vm::new();
                worker_vm.script_args = script_args;
                worker_vm.host.routers = routers;
                worker_vm.host.http_clients = http_clients;
                worker_vm.host.db_pools = db_pools;
                worker_vm.host.db_pool_free = db_pool_free;
                worker_vm.host.spawn_tracker = spawn_tracker;
                worker_vm.host.cancel_token = worker_cancel;
                worker_vm.host.shared_module = Some(Arc::clone(&mod_worker));
                worker_vm.host.permissions = worker_perms;
                worker_vm.host.password_hash_gate = worker_hash_gate;
                let (lock, cv) = &*queue;
                loop {
                    let item = {
                        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(item) = q.buf.pop_front() {
                                break Some(item);
                            }
                            if q.closed {
                                break None;
                            }
                            q = cv.wait(q).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some((stream, permit)) = item else {
                        break;
                    };
                    serve_connection_isolated(
                        &mut worker_vm,
                        &mod_worker,
                        rid,
                        stream,
                        permit,
                        idle_timeout,
                        header_timeout,
                        body_timeout,
                        max_body,
                        worker_grpc.clone(),
                    );
                    crate::vm::exec_map::flush_stdout();
                }
            });
        }
        let watch_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = if watch_signals {
            let watch_stop = Arc::clone(&stop_flag);
            let watch_done_flag = Arc::clone(&watch_done);
            let watch_cancel = server_cancel.clone();
            Some(scope.spawn(move || {
                while !watch_done_flag.load(Ordering::Acquire)
                    && !watch_stop.load(Ordering::Acquire)
                {
                    if SIGNAL_STOP.load(Ordering::Acquire) {
                        watch_cancel.cancel();
                        watch_stop.store(true, Ordering::Release);
                        if let Some(wake_addr) = bound_addr {
                            wake_socket_addr(wake_addr);
                        }
                        break;
                    }
                    std::thread::park_timeout(Duration::from_millis(50));
                }
            }))
        } else {
            None
        };
        let mut backoff_ms = 5u64;
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    backoff_ms = 5;
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nodelay(true);
                    let Some(permit) = ip_limiter.try_acquire(peer_addr.ip()) else {
                        if routers.get(rid).is_some_and(|r| r.metrics_path.is_some()) {
                            crate::native::metrics::record_http_rejected("max_conns_per_ip");
                        }
                        send_503_nonblocking(stream);
                        continue;
                    };
                    enum EnqueueStatus {
                        Queued,
                        Full(TcpStream),
                        Closed,
                    }
                    let (lock, cv) = &*conn_queue;
                    let status = {
                        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if q.closed {
                            EnqueueStatus::Closed
                        } else if q.buf.len() >= queue_cap {
                            EnqueueStatus::Full(stream)
                        } else {
                            q.buf.push_back((stream, permit));
                            cv.notify_one();
                            EnqueueStatus::Queued
                        }
                    };
                    match status {
                        EnqueueStatus::Queued => {}
                        EnqueueStatus::Full(stream) => {
                            if routers.get(rid).is_some_and(|r| r.metrics_path.is_some()) {
                                crate::native::metrics::record_http_rejected("queue_full");
                            }
                            send_503_nonblocking(stream);
                            continue;
                        }
                        EnqueueStatus::Closed => break,
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    if stop_flag.load(Ordering::Acquire) || is_fatal_accept_error(&e) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(50);
                }
            }
        }
        server_cancel.cancel();
        {
            let (lock, cv) = &*conn_queue;
            let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            q.buf.clear();
            cv.notify_all();
        }
        if let Some(w) = watcher {
            watch_done.store(true, Ordering::Release);
            w.thread().unpark();
        }
    });
}

enum DispatchedHttpResponse {
    Obj(Obj),
    CompressedObj {
        status: i64,
        body: Vec<u8>,
        headers: OrderedMap,
        set_cookies: Vec<Obj>,
    },
    StaticFile {
        status: i64,
        headers: OrderedMap,
        set_cookies: Vec<Obj>,
        file: Option<std::fs::File>,
        len: u64,
    },
    Stream {
        status: i64,
        headers: OrderedMap,
        set_cookies: Vec<Obj>,
        stream: HttpStreamSpec,
    },
    WsUpgrade {
        head_101: Vec<u8>,
        state: Arc<WsConnState>,
    },
}

#[inline]
fn set_matched_params_on_record(req: &mut StructData, params: MatchedParams) {
    let params = match params {
        MatchedParams::None => Obj::Map(Arc::new(OrderedMap::new())),
        MatchedParams::One(key, value) => Obj::deferred_map_entry(key, value),
        MatchedParams::Many(entries) => Obj::deferred_field(move || {
            Obj::Map(Arc::new(OrderedMap::from_vec(entries)))
        }),
    };
    req.set_obj(5, params);
}

impl Vm {
    pub(crate) fn wake_router_listener(&self, rid: usize) {
        if let Some(router) = self.host.routers.get(rid)
            && let Ok(guard) = router.listen_addr.lock()
            && let Some(addr) = *guard
        {
            wake_socket_addr(addr);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_ws_handler(
        &mut self,
        module: &Module,
        handler: &Obj,
        ws_obj: Obj,
        req_obj: Obj,
        guard_ctx: Option<Obj>,
        ws_state: Arc<WsConnState>,
        ws_cancel: crate::vm::CancelToken,
    ) -> Result<(), RuntimeError> {
        struct WsSpawnGuard {
            state: Arc<WsConnState>,
            cancel_token: crate::vm::CancelToken,
        }
        impl Drop for WsSpawnGuard {
            fn drop(&mut self) {
                let _ = self.state.close(Some(1000), "");
                self.cancel_token.cancel();
            }
        }

        let func_id = match handler {
            Obj::Func(fid) => *fid,
            Obj::Closure(cd) => cd.func_id,
            _ => return Err(err_msg("Expected WebSocket handler function")),
        };
        let obj_params = module
            .functions
            .get(func_id as usize)
            .map(|f| f.obj_params)
            .unwrap_or(1);
        let mut call_args = Vec::with_capacity(3);
        call_args.push(ws_obj);
        if let Some(ctx) = guard_ctx {
            call_args.push(req_obj);
            call_args.push(ctx);
        } else if obj_params >= 2 {
            call_args.push(req_obj);
        }

        let mod_arc = self
            .host
            .shared_module
            .get_or_insert_with(|| Arc::new(module.clone()))
            .clone();
        let tracker = Arc::clone(&self.host.spawn_tracker);
        let spawn_tracker_bg = Arc::clone(&tracker);
        let script_args = self.script_args.clone();
        let routers = self.host.routers.clone();
        let http_clients = self.host.http_clients.clone();
        let db_pools = self.host.db_pools.clone();
        let db_pool_free = self.host.db_pool_free.clone();
        let permissions = Arc::clone(&self.host.permissions);
        let password_hash_gate = self.host.password_hash_gate.clone();
        let handler_clone = handler.clone();

        let guard_cancel = ws_cancel.clone();
        let ws_state_bg = Arc::clone(&ws_state);
        if let Err(err) = tracker.spawn_task("conduit-ws-handler", move |mut permit| {
            let _guard = WsSpawnGuard {
                state: ws_state_bg,
                cancel_token: guard_cancel.clone(),
            };
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut child_vm = Vm::new();
                child_vm.script_args = script_args;
                child_vm.host.routers = routers;
                child_vm.host.http_clients = http_clients;
                child_vm.host.db_pools = db_pools;
                child_vm.host.db_pool_free = db_pool_free;
                child_vm.host.spawn_tracker = spawn_tracker_bg;
                child_vm.host.cancel_token = ws_cancel;
                child_vm.host.shared_module = Some(Arc::clone(&mod_arc));
                child_vm.host.permissions = permissions;
                child_vm.host.password_hash_gate = password_hash_gate;
                child_vm.set_call_cancellation(None, None);
                let call_res =
                    child_vm.invoke_http_fn_raw(&mod_arc, 0, 0, &handler_clone, &call_args);
                let was_cancelled = child_vm.check_call_cancelled().is_some();
                if let Err(ref e) = call_res
                    && !was_cancelled
                {
                    eprintln!("[ws] handler error: {}", e.message);
                }
                crate::vm::exec_map::flush_stdout();
                was_cancelled
            }));
            match res {
                Ok(was_cancelled) => {
                    if was_cancelled || guard_cancel.is_cancelled() {
                        permit.mark_cancelled();
                    }
                }
                Err(_) => {
                    if guard_cancel.is_cancelled() {
                        permit.mark_cancelled();
                    }
                    eprintln!("[ws] handler task panicked");
                    crate::vm::exec_map::flush_stdout();
                }
            }
        }) {
            let _ = ws_state.close(Some(1011), "task limit or spawn failure");
            return Err(err);
        }
        Ok(())
    }

    fn invoke_http_fn_raw(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        handler: &Obj,
        args: &[Obj],
    ) -> Result<ExecResult, RuntimeError> {
        let (func_id, has_closure) = match handler {
            Obj::Func(fid) => (*fid, false),
            Obj::Closure(cd) => (cd.func_id, true),
            _ => return Err(err_msg("Expected HTTP handler function")),
        };
        let closure_slot = if has_closure {
            self.ensure_capacity(s_top, o_top + 1);
            self.objs[o_top] = handler.clone();
            o_top
        } else {
            usize::MAX
        };
        let child_s = s_top;
        let child_o = if has_closure { o_top + 1 } else { o_top };
        let func = &module.functions[func_id as usize];
        let used_objs = (func.num_objs as usize).max(args.len()).max(1);
        self.ensure_capacity(
            child_s + func.num_scalars.max(1) as usize,
            child_o + used_objs,
        );
        for (i, arg) in args.iter().enumerate() {
            self.objs[child_o + i] = arg.clone();
        }
        let res = self.exec_from(module, func_id, child_s, child_o, closure_slot);
        if has_closure {
            self.objs[closure_slot] = Obj::Empty;
        }
        match res {
            Ok(val) => {
                if used_objs > func.num_objs as usize {
                    self.clear_obj_range(
                        child_o + func.num_objs as usize,
                        used_objs - func.num_objs as usize,
                    );
                }
                Ok(val)
            }
            Err(e) => {
                self.clear_obj_range(child_o, used_objs);
                Err(e)
            }
        }
    }

    fn invoke_http_fn(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        handler: &Obj,
        args: &[Obj],
    ) -> Result<Obj, RuntimeError> {
        match self.invoke_http_fn_raw(module, s_top, o_top, handler, args)? {
            ExecResult::Obj(o) => Ok(o),
            _ => Err(err_msg("HTTP handler must return an object")),
        }
    }

    fn extract_router_id(&self, obj: &Obj) -> Result<usize, RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg("Expected Router"));
        };
        if rec.schema_id != SCHEMA_HTTP_ROUTER {
            return Err(err_msg("Expected Router"));
        }
        let id = rec.get_scalar(0) as usize;
        if id >= self.host.routers.len() {
            return Err(err_msg("Invalid Router handle"));
        }
        Ok(id)
    }

    fn extract_client_id(&self, obj: &Obj) -> Result<usize, RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg("Expected http.Client"));
        };
        if rec.schema_id != SCHEMA_HTTP_CLIENT {
            return Err(err_msg("Expected http.Client"));
        }
        let cid = rec.get_scalar(0) as usize;
        if cid >= self.host.http_clients.len() {
            return Err(err_msg("Invalid http.Client handle"));
        }
        Ok(cid)
    }

    fn extract_response_fields<'a>(
        &self,
        obj: &'a Obj,
    ) -> Result<(i64, &'a str, Option<&'a OrderedMap>), RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg("Expected Response"));
        };
        if rec.schema_id != SCHEMA_HTTP_RESPONSE {
            return Err(err_msg("Expected Response"));
        }
        let status = rec.get_scalar(0) as i64;
        let body = match rec.get_obj(0) {
            Obj::Str(s) => s.as_str(),
            _ => "",
        };
        let headers = match rec.get_obj(1) {
            Obj::Map(m) => Some(m.as_ref()),
            _ => None,
        };
        Ok((status, body, headers))
    }

    fn extract_response_set_cookies<'a>(&self, obj: &'a Obj) -> &'a [Obj] {
        if let Obj::Record(rec) = obj
            && rec.schema_id == SCHEMA_HTTP_RESPONSE
            && rec.obj_len >= 3
            && let Obj::List(ListStorage::Obj(items)) = rec.get_obj(2)
        {
            items.as_slice()
        } else {
            &[]
        }
    }

    fn dispatch_router_request(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        router_id: usize,
        req_obj: Obj,
    ) -> Result<Obj, RuntimeError> {
        match self.dispatch_router_request_inner(module, s_top, o_top, router_id, req_obj, false)? {
            DispatchedHttpResponse::Obj(obj) => Ok(obj),
            DispatchedHttpResponse::CompressedObj { .. }
            | DispatchedHttpResponse::StaticFile { .. }
            | DispatchedHttpResponse::Stream { .. }
            | DispatchedHttpResponse::WsUpgrade { .. } => unreachable!(),
        }
    }

    #[allow(dead_code)]
    fn dispatch_router_request_inner(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        router_id: usize,
        req_obj: Obj,
        allow_file_stream: bool,
    ) -> Result<DispatchedHttpResponse, RuntimeError> {
        self.dispatch_router_request_with_peer(
            module,
            s_top,
            o_top,
            router_id,
            None,
            req_obj,
            allow_file_stream,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_router_request_with_peer(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        router_id: usize,
        peer_ip: Option<IpAddr>,
        req_obj: Obj,
        allow_file_stream: bool,
    ) -> Result<DispatchedHttpResponse, RuntimeError> {
        let created_scope = if self.host.task_scope.is_none() {
            let scope = crate::native::task::TaskScope::new(self.host.cancel_token.child());
            self.host.task_scope = Some(Arc::clone(&scope));
            Some(scope)
        } else {
            None
        };
        let mut res = self.dispatch_router_request_with_peer_impl(
            module,
            s_top,
            o_top,
            router_id,
            peer_ip,
            req_obj,
            allow_file_stream,
        );
        if let Some(scope) = created_scope {
            self.host.task_scope = None;
            if let Ok(DispatchedHttpResponse::Stream { ref mut stream, .. }) = res {
                stream.task_scope = Some(Arc::new(crate::native::task::TaskScopeGuard::new(
                    scope,
                    std::time::Duration::from_millis(250),
                )));
            } else {
                let _ = scope.close_and_drain(std::time::Duration::from_millis(250));
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_router_request_with_peer_impl(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        router_id: usize,
        peer_ip: Option<IpAddr>,
        mut req_obj: Obj,
        allow_file_stream: bool,
    ) -> Result<DispatchedHttpResponse, RuntimeError> {
        let (cors_origin, metrics_path, request_id_enabled, access_log_enabled) = {
            let r = &self.host.routers[router_id];
            (
                r.cors_origin.clone(),
                r.metrics_path.clone(),
                r.request_id_enabled,
                r.access_log_enabled,
            )
        };
        let metrics_enabled = metrics_path.is_some();
        let started_at = (metrics_enabled || access_log_enabled).then(std::time::Instant::now);
        if metrics_enabled {
            crate::native::metrics::http_in_flight_inc();
        }
        let _in_flight_guard = HttpInFlightGuard(metrics_enabled);

        let request_id: Option<String> = if request_id_enabled {
            let existing = {
                let Obj::Record(ref rec) = req_obj else {
                    return Err(err_msg("Expected Request"));
                };
                if rec.schema_id != SCHEMA_HTTP_REQUEST {
                    return Err(err_msg("Expected Request"));
                }
                request_header_str(rec, "x-request-id")
                    .and_then(|v| sanitize_request_id(&v).map(str::to_string))
            };
            if let Some(id) = existing {
                Some(id)
            } else {
                let new_id = crate::native::crypto::generate_request_id();
                if let Obj::Record(ref mut rec_arc) = req_obj {
                    let existing_hdrs = rec_arc.get_obj(3);
                    let mut hdrs = match existing_hdrs {
                        Obj::Map(m) => (**m).clone(),
                        _ => OrderedMap::with_capacity(2),
                    };
                    hdrs.set(
                        MapKey::Str(header_key("x-request-id")),
                        MapVal::Obj(Obj::str(&new_id)),
                    );
                    Arc::make_mut(rec_arc).set_obj(3, Obj::Map(Arc::new(hdrs)));
                }
                Some(new_id)
            }
        } else {
            None
        };

        let source = match &req_obj {
            Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_REQUEST => Arc::clone(rec),
            _ => return Err(err_msg("Expected Request")),
        };
        let req_method = match source.get_obj(0) {
            Obj::Str(s) => s.as_str(),
            _ => "GET",
        };
        let req_path = match source.get_obj(1) {
            Obj::Str(s) => s.as_str(),
            _ => "/",
        };
        let is_head = req_method.eq_ignore_ascii_case("HEAD");

        let mut allowed_rate_limit: Option<RateLimitInfo> = None;
        if !self.host.routers[router_id].rate_limits.is_empty() {
            let xff = request_header_str(&source, "x-forwarded-for");
            let router = &self.host.routers[router_id];
            let client_ip = resolve_client_ip(peer_ip, xff.as_deref(), &router.trusted_nets);
            let decision = {
                let mut store = router
                    .rate_limit_store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                store.check_rules(
                    &router.rate_limits,
                    req_path,
                    client_ip,
                    std::time::Instant::now(),
                )
            };
            match decision {
                Some(RateLimitDecision::Allowed(info)) => {
                    allowed_rate_limit = Some(info);
                }
                Some(RateLimitDecision::Limited {
                    limit,
                    reset_secs,
                    retry_after_secs,
                }) => {
                    let mut hdrs = OrderedMap::with_capacity(7);
                    hdrs.set(
                        MapKey::Str(header_key("content-type")),
                        MapVal::Obj(Obj::str("text/plain; charset=utf-8")),
                    );
                    hdrs.set(
                        MapKey::Str(header_key("retry-after")),
                        MapVal::Obj(Obj::str(retry_after_secs.to_string())),
                    );
                    hdrs.set(
                        MapKey::Str(header_key("x-ratelimit-limit")),
                        MapVal::Obj(Obj::str(limit.to_string())),
                    );
                    hdrs.set(
                        MapKey::Str(header_key("x-ratelimit-remaining")),
                        MapVal::Obj(Obj::str("0")),
                    );
                    hdrs.set(
                        MapKey::Str(header_key("x-ratelimit-reset")),
                        MapVal::Obj(Obj::str(reset_secs.to_string())),
                    );
                    attach_response_observability(
                        &mut hdrs,
                        cors_origin.as_deref(),
                        None,
                        request_id.as_deref(),
                    );
                    if metrics_enabled {
                        crate::native::metrics::record_http_rejected("rate_limit");
                    }
                    let body = "Too Many Requests";
                    record_http_observability(
                        metrics_enabled,
                        access_log_enabled,
                        started_at,
                        req_method,
                        "__rate_limited__",
                        req_path,
                        429,
                        if is_head { 0 } else { body.len() as u64 },
                        request_id.as_deref(),
                        peer_ip,
                    );
                    let mut s = StructData::new(SCHEMA_HTTP_RESPONSE, 1, 2);
                    s.set_scalar(0, 429);
                    s.set_obj(0, Obj::str(body));
                    s.set_obj(1, Obj::Map(Arc::new(hdrs)));
                    return Ok(DispatchedHttpResponse::Obj(Obj::Record(Arc::new(s))));
                }
                None => {}
            }
        }
        let mut route_label: std::borrow::Cow<'static, str> =
            std::borrow::Cow::Borrowed("__unmatched__");
        let mut resp = if req_method == "OPTIONS"
            && cors_origin.is_some()
            && self.host.routers[router_id]
                .lookup_route(req_method, req_path)
                .is_err()
        {
            route_label = std::borrow::Cow::Borrowed("__preflight__");
            let mut hdrs = OrderedMap::with_capacity(3);
            hdrs.set(
                MapKey::Str(header_key("access-control-allow-methods")),
                MapVal::Obj(Obj::str("GET, POST, PUT, PATCH, DELETE, OPTIONS")),
            );
            hdrs.set(
                MapKey::Str(header_key("access-control-allow-headers")),
                MapVal::Obj(Obj::str("Content-Type, Authorization")),
            );
            let mut s = StructData::new(SCHEMA_HTTP_RESPONSE, 1, 2);
            s.set_scalar(0, 204);
            s.set_obj(0, Obj::str(""));
            s.set_obj(1, Obj::Map(Arc::new(hdrs)));
            Some(Obj::Record(Arc::new(s)))
        } else {
            None
        };
        if resp.is_none() {
            let before_len = self.host.routers[router_id].before.len();
            for idx in 0..before_len {
                let hook = {
                    let (prefix, h) = &self.host.routers[router_id].before[idx];
                    if let Some(p) = prefix
                        && !route_prefix_matches(p, req_path)
                    {
                        continue;
                    }
                    h.clone()
                };
                let out = self.invoke_http_fn(
                    module,
                    s_top,
                    o_top,
                    &hook,
                    std::slice::from_ref(&req_obj),
                )?;
                if out != Obj::Empty {
                    route_label = std::borrow::Cow::Borrowed("__middleware__");
                    resp = Some(out);
                    break;
                }
            }
        }

        let mut cached_to_restore: Option<(Arc<StructData>, Arc<StructData>)> = None;
        let mut static_passthrough: Option<(Arc<VmString>, Option<std::fs::File>, u64)> = None;
        let mut resp = match resp {
            Some(r) => r,
            None => {
                if let Some(ref mp) = metrics_path
                    && req_path == mp.as_ref()
                    && (req_method == "GET" || req_method == "HEAD")
                {
                    route_label = std::borrow::Cow::Owned(mp.to_string());
                    let body = crate::native::metrics::render_prometheus();
                    let mut hdrs = OrderedMap::with_capacity(2);
                    hdrs.set(
                        MapKey::Str(header_key("content-type")),
                        MapVal::Obj(Obj::str("text/plain; version=0.0.4; charset=utf-8")),
                    );
                    make_response_with_headers(200, Obj::str(body), hdrs)
                } else {
                    let ws_candidate = {
                        let router = &self.host.routers[router_id];
                        router.lookup_ws_route(req_path).map(|(entry, params)| {
                            let pat = if entry.trimmed_pattern.is_empty() {
                                std::borrow::Cow::Borrowed("/")
                            } else {
                                std::borrow::Cow::Owned(format!("/{}", entry.trimmed_pattern))
                            };
                            (entry.handler.clone(), entry.guard.clone(), params, pat)
                        })
                    };
                    let req_upgrade = request_header_str(&source, "upgrade");
                    let req_conn = request_header_str(&source, "connection");
                    let prefer_ws = ws_candidate.is_some()
                        && (is_ws_upgrade_request(
                            req_method,
                            req_upgrade.as_deref(),
                            req_conn.as_deref(),
                        ) || req_upgrade.is_some()
                            || self.host.routers[router_id]
                                .lookup_route(req_method, req_path)
                                .is_err());
                    if prefer_ws {
                        let (ws_handler, ws_guard, ws_params, pat) = ws_candidate.unwrap();
                        route_label = pat;
                        if !matches!(ws_params, MatchedParams::None)
                            && let Obj::Record(ref mut rec_arc) = req_obj
                        {
                            set_matched_params_on_record(Arc::make_mut(rec_arc), ws_params);
                        }
                        let guard_ctx = if let Some(ref g) = ws_guard {
                            let gres = self.invoke_http_fn(
                                module,
                                s_top,
                                o_top,
                                g,
                                std::slice::from_ref(&req_obj),
                            )?;
                            if matches!(&gres, Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_RESPONSE) {
                                gres
                            } else {
                                Obj::Record(Arc::new({
                                    // Marker carried only locally below; store context in Option.
                                    let mut wrapper = StructData::new(0xFFFF_FFFF, 0, 1);
                                    wrapper.set_obj(0, gres);
                                    wrapper
                                }))
                            }
                        } else {
                            Obj::Empty
                        };
                        match guard_ctx {
                            Obj::Record(ref wrec) if wrec.schema_id == crate::vm::value::SCHEMA_HTTP_RESPONSE => {
                                guard_ctx
                            }
                            other_ctx => {
                                let extracted_ctx = match other_ctx {
                                    Obj::Record(ref wrec) if wrec.schema_id == 0xFFFF_FFFF => {
                                        Some(wrec.get_obj(0).clone())
                                    }
                                    _ => None,
                                };
                                let ver_hdr = request_header_str(&source, "sec-websocket-version");
                                let key_hdr = request_header_str(&source, "sec-websocket-key");
                                let origin_hdr = request_header_str(&source, "origin");
                                let proto_hdr = request_header_str(&source, "sec-websocket-protocol");
                                let (ws_mf, ws_mm, supported_protos) = {
                                    let r = &self.host.routers[router_id];
                                    (
                                        clamp_ws_limit(r.ws_max_frame_bytes, DEFAULT_MAX_FRAME_BYTES),
                                        clamp_ws_limit(r.ws_max_message_bytes, DEFAULT_MAX_MESSAGE_BYTES),
                                        r.ws_protocols.clone(),
                                    )
                                };
                                match validate_ws_upgrade_headers(
                                    req_method,
                                    req_upgrade.as_deref(),
                                    req_conn.as_deref(),
                                    ver_hdr.as_deref(),
                                    key_hdr.as_deref(),
                                    origin_hdr.as_deref(),
                                    proto_hdr.as_deref(),
                                    cors_origin.as_deref(),
                                    &supported_protos,
                                ) {
                                    Err(rej) => {
                                        let mut hdrs = OrderedMap::with_capacity(2);
                                        hdrs.set(
                                            MapKey::Str(header_key("content-type")),
                                            MapVal::Obj(Obj::str("text/plain; charset=utf-8")),
                                        );
                                        if let Some((hk, hv)) = rej.extra_header {
                                            hdrs.set(
                                                MapKey::Str(header_key(&hk.to_ascii_lowercase())),
                                                MapVal::Obj(Obj::str(hv)),
                                            );
                                        }
                                        make_response_with_headers(rej.status, Obj::str(rej.body), hdrs)
                                    }
                                    Ok(accepted) if !allow_file_stream => {
                                        make_ws_101_preview_response(
                                            &accepted.accept,
                                            accepted.protocol.as_deref(),
                                        )
                                    }
                                    Ok(accepted) => {
                                        let mut extra_hdrs = OrderedMap::with_capacity(2);
                                        attach_response_observability(
                                            &mut extra_hdrs,
                                            cors_origin.as_deref(),
                                            allowed_rate_limit,
                                            request_id.as_deref(),
                                        );
                                        let head_101 = build_ws_101_response(
                                            &accepted.accept,
                                            accepted.protocol.as_deref(),
                                            Some(&extra_hdrs),
                                            &[],
                                        );
                                        let ws_cancel = self.host.cancel_token.child();
                                        let (ws_id, ws_state) = WsConnState::open_server(
                                            req_path.to_string(),
                                            accepted.protocol,
                                            ws_mf,
                                            ws_mm,
                                            ws_cancel.clone(),
                                        );
                                        let ws_obj = make_ws_conn_obj(ws_id);
                                        record_http_observability(
                                            metrics_enabled,
                                            access_log_enabled,
                                            started_at,
                                            req_method,
                                            &route_label,
                                            req_path,
                                            101,
                                            0,
                                            request_id.as_deref(),
                                            peer_ip,
                                        );
                                        self.spawn_ws_handler(
                                            module,
                                            &ws_handler,
                                            ws_obj,
                                            req_obj,
                                            extracted_ctx,
                                            Arc::clone(&ws_state),
                                            ws_cancel,
                                        )?;
                                        return Ok(DispatchedHttpResponse::WsUpgrade {
                                            head_101,
                                            state: ws_state,
                                        });
                                    }
                                }
                            }
                        }
                    } else {
                    let matched = match self.host.routers[router_id].lookup_route(req_method, req_path) {
                        Ok((entry, params)) => {
                            let pat = if entry.trimmed_pattern.is_empty() {
                                std::borrow::Cow::Borrowed("/")
                            } else {
                                std::borrow::Cow::Owned(format!("/{}", entry.trimmed_pattern))
                            };
                            Ok((
                                entry.handler.clone(),
                                entry.query_plan,
                                entry.body_json_plan,
                                entry.guard.clone(),
                                entry.auto_resp_kind,
                                params,
                                pat,
                            ))
                        }
                        Err(status) => Err(status),
                    };
                    match matched {
                        Ok((
                            handler,
                            query_plan,
                            body_plan,
                            guard,
                            auto_resp_kind,
                            MatchedParams::None,
                            pat,
                        )) => {
                            route_label = pat;
                            self.invoke_http_route_handler(
                                module,
                                s_top,
                                o_top,
                                &handler,
                                query_plan,
                                body_plan,
                                guard.as_ref(),
                                auto_resp_kind,
                                &req_obj,
                            )?
                        }
                        Ok((
                            handler,
                            query_plan,
                            body_plan,
                            guard,
                            auto_resp_kind,
                            matched_params,
                            pat,
                        )) => {
                            route_label = pat;
                            let mut cached = self.host.cached_http_req.take();
                            let Obj::Record(ref mut rec_arc) = req_obj else {
                                return Err(err_msg("Expected Request"));
                            };
                            if let Some((ref mut last_src, ref mut cached_rec)) = cached
                                && cached_rec.obj_len == rec_arc.obj_len
                                && let Some(cached_mut) = Arc::get_mut(cached_rec)
                            {
                                if !Arc::ptr_eq(last_src, rec_arc) {
                                    for idx in 0..rec_arc.obj_len as usize {
                                        if idx != 5 {
                                            cached_mut.set_obj(idx, rec_arc.raw_obj(idx).clone());
                                        }
                                    }
                                    *last_src = Arc::clone(rec_arc);
                                }
                                set_matched_params_on_record(cached_mut, matched_params);
                                req_obj = Obj::Record(Arc::clone(cached_rec));
                            } else {
                                let src_arc = Arc::clone(rec_arc);
                                let req_mut = Arc::make_mut(rec_arc);
                                set_matched_params_on_record(req_mut, matched_params);
                                if let Obj::Record(new_arc) = &req_obj {
                                    cached = Some((src_arc, Arc::clone(new_arc)));
                                }
                            }
                            cached_to_restore = cached;
                            self.invoke_http_route_handler(
                                module,
                                s_top,
                                o_top,
                                &handler,
                                query_plan,
                                body_plan,
                                guard.as_ref(),
                                auto_resp_kind,
                                &req_obj,
                            )?
                        }
                        Err(status) => {
                            let if_none_match = request_header_str(&source, "if-none-match");
                            let if_modified_since = request_header_str(&source, "if-modified-since");
                            let range_hdr = request_header_str(&source, "range");
                            if let Some(outcome) = resolve_static_file_with_headers(
                                &self.host.routers[router_id].statics,
                                req_method,
                                req_path,
                                &self.host.permissions,
                                if_none_match.as_deref(),
                                if_modified_since.as_deref(),
                                range_hdr.as_deref(),
                            ) {
                                route_label = self.host.routers[router_id]
                                    .statics
                                    .iter()
                                    .find(|(p, _)| route_prefix_matches(p, req_path))
                                    .map(|(p, _)| {
                                        let trimmed = p.trim_end_matches('/');
                                        if trimmed.is_empty() {
                                            std::borrow::Cow::Borrowed("/*")
                                        } else {
                                            std::borrow::Cow::Owned(format!("{}/*", trimmed))
                                        }
                                    })
                                    .unwrap_or(std::borrow::Cow::Borrowed("__static__"));
                                let has_matching_after =
                                    self.host.routers[router_id].after.iter().any(|(prefix, _)| {
                                        prefix
                                            .as_ref()
                                            .is_none_or(|p| route_prefix_matches(p, req_path))
                                    });
                                match outcome {
                                    StaticFileOutcome::NotModified { content_type: _, meta } => {
                                        let mut headers = build_static_headers(None, &meta, None);
                                        if allow_file_stream && !has_matching_after {
                                            attach_response_observability(
                                                &mut headers,
                                                cors_origin.as_deref(),
                                                allowed_rate_limit,
                                                request_id.as_deref(),
                                            );
                                            if cached_to_restore.is_some() {
                                                self.host.cached_http_req = cached_to_restore;
                                            }
                                            record_http_observability(
                                                metrics_enabled,
                                                access_log_enabled,
                                                started_at,
                                                req_method,
                                                &route_label,
                                                req_path,
                                                304,
                                                0,
                                                request_id.as_deref(),
                                                peer_ip,
                                            );
                                            return Ok(DispatchedHttpResponse::StaticFile {
                                                status: 304,
                                                headers,
                                                set_cookies: Vec::new(),
                                                file: None,
                                                len: 0,
                                            });
                                        }
                                        make_response_with_headers(304, Obj::str(""), headers)
                                    }
                                    StaticFileOutcome::RangeNotSatisfiable { total_len } => {
                                        let mut headers = OrderedMap::with_capacity(3);
                                        headers.set(
                                            MapKey::Str(header_key("content-type")),
                                            MapVal::Obj(Obj::str("text/plain; charset=utf-8")),
                                        );
                                        headers.set(
                                            MapKey::Str(header_key("content-range")),
                                            MapVal::Obj(Obj::str(format!("bytes */{}", total_len))),
                                        );
                                        headers.set(
                                            MapKey::Str(header_key("accept-ranges")),
                                            MapVal::Obj(Obj::str("bytes")),
                                        );
                                        make_response_with_headers(
                                            416,
                                            Obj::str("Range Not Satisfiable"),
                                            headers,
                                        )
                                    }
                                    other => {
                                        let (static_status, resolved, meta, content_range) =
                                            match other {
                                                StaticFileOutcome::Full { file, meta } => {
                                                    (200, file, meta, None)
                                                }
                                                StaticFileOutcome::Partial {
                                                    file,
                                                    start,
                                                    end,
                                                    meta,
                                                } => {
                                                    let cr = format!(
                                                        "bytes {}-{}/{}",
                                                        start, end, meta.total_len
                                                    );
                                                    (206, file, meta, Some(cr))
                                                }
                                                _ => unreachable!(),
                                            };
                                        let len = resolved.len();
                                        let mut headers = build_static_headers(
                                            Some(resolved.content_type),
                                            &meta,
                                            content_range,
                                        );
                                        if allow_file_stream && !has_matching_after {
                                            attach_response_observability(
                                                &mut headers,
                                                cors_origin.as_deref(),
                                                allowed_rate_limit,
                                                request_id.as_deref(),
                                            );
                                            if cached_to_restore.is_some() {
                                                self.host.cached_http_req = cached_to_restore;
                                            }
                                            let file = match resolved.body {
                                                StaticFileBody::File { file, .. } => Some(file),
                                                StaticFileBody::HeadOnly { .. } => None,
                                            };
                                            record_http_observability(
                                                metrics_enabled,
                                                access_log_enabled,
                                                started_at,
                                                req_method,
                                                &route_label,
                                                req_path,
                                                static_status,
                                                if is_head { 0 } else { len },
                                                request_id.as_deref(),
                                                peer_ip,
                                            );
                                            return Ok(DispatchedHttpResponse::StaticFile {
                                                status: static_status,
                                                headers,
                                                set_cookies: Vec::new(),
                                                file,
                                                len,
                                            });
                                        } else if allow_file_stream {
                                            let file_opt = match resolved.body {
                                                StaticFileBody::HeadOnly { .. } => None,
                                                StaticFileBody::File { file, .. } => Some(file),
                                            };
                                            let sentinel_str = Arc::new(VmString::from(""));
                                            static_passthrough =
                                                Some((Arc::clone(&sentinel_str), file_opt, len));
                                            make_response_with_headers(
                                                static_status,
                                                Obj::Str(sentinel_str),
                                                headers,
                                            )
                                        } else {
                                            match resolved.body {
                                                StaticFileBody::HeadOnly { .. } => {
                                                    make_response_with_headers(
                                                        static_status,
                                                        Obj::str(""),
                                                        headers,
                                                    )
                                                }
                                                StaticFileBody::File { file, len } => {
                                                    let mut bytes = Vec::with_capacity(
                                                        (len as usize)
                                                            .min(crate::native::http::MAX_BODY),
                                                    );
                                                    let mut limited = std::io::Read::take(file, len);
                                                    if std::io::Read::read_to_end(
                                                        &mut limited,
                                                        &mut bytes,
                                                    )
                                                    .is_ok()
                                                    {
                                                        let body = String::from_utf8_lossy(&bytes)
                                                            .into_owned();
                                                        make_response_with_headers(
                                                            static_status,
                                                            Obj::str(&body),
                                                            headers,
                                                        )
                                                    } else {
                                                        make_response_obj(
                                                            404,
                                                            "Not Found",
                                                            Some("text/plain; charset=utf-8"),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if status == 405 {
                                make_response_obj(405, "Method Not Allowed", Some("text/plain; charset=utf-8"))
                            } else {
                                make_response_obj(404, "Not Found", Some("text/plain; charset=utf-8"))
                            }
                        }
                    }
                    }
                }
            }
        };

        let after_len = self.host.routers[router_id].after.len();
        for idx in 0..after_len {
            let hook = {
                let (prefix, h) = &self.host.routers[router_id].after[idx];
                if let Some(p) = prefix
                    && !route_prefix_matches(p, req_path)
                {
                    continue;
                }
                h.clone()
            };
            resp = self.invoke_http_fn(
                module,
                s_top,
                o_top,
                &hook,
                &[req_obj.clone(), resp],
            )?;
        }
        if (cors_origin.is_some() || allowed_rate_limit.is_some() || request_id.is_some())
            && let Obj::Record(ref mut rec_arc) = resp
            && rec_arc.schema_id == SCHEMA_HTTP_RESPONSE
        {
            let rec_mut = Arc::make_mut(rec_arc);
            let mut hdrs = match rec_mut.get_obj(1) {
                Obj::Map(m) => (**m).clone(),
                _ => OrderedMap::with_capacity(4),
            };
            attach_response_observability(
                &mut hdrs,
                cors_origin.as_deref(),
                allowed_rate_limit,
                request_id.as_deref(),
            );
            rec_mut.set_obj(1, Obj::Map(Arc::new(hdrs)));
        }
        if cached_to_restore.is_some() {
            self.host.cached_http_req = cached_to_restore;
        }
        if let Some((sentinel_str, file_opt, static_len)) = static_passthrough
            && let Obj::Record(ref rec) = resp
            && rec.schema_id == SCHEMA_HTTP_RESPONSE
            && matches!(rec.raw_obj(0), Obj::Str(s) if Arc::ptr_eq(s, &sentinel_str))
        {
            let status = rec.get_scalar(0) as i64;
            let headers = match rec.get_obj(1) {
                Obj::Map(m) => (**m).clone(),
                _ => OrderedMap::new(),
            };
            let set_cookies = self.extract_response_set_cookies(&resp).to_vec();
            let len = if status == 204 || status == 304 { 0 } else { static_len };
            record_http_observability(
                metrics_enabled,
                access_log_enabled,
                started_at,
                req_method,
                &route_label,
                req_path,
                status,
                if is_head { 0 } else { len },
                request_id.as_deref(),
                peer_ip,
            );
            if status == 204 || status == 304 {
                return Ok(DispatchedHttpResponse::StaticFile {
                    status,
                    headers,
                    set_cookies,
                    file: None,
                    len: 0,
                });
            }
            return Ok(DispatchedHttpResponse::StaticFile {
                status,
                headers,
                set_cookies,
                file: file_opt,
                len: static_len,
            });
        }
        if let Some(stream) = extract_response_stream_spec(&resp) {
            let Ok((status, _, headers_opt)) = self.extract_response_fields(&resp) else {
                return Err(err_msg("Expected Response"));
            };
            let headers = headers_opt.cloned().unwrap_or_default();
            let set_cookies = self.extract_response_set_cookies(&resp).to_vec();
            record_http_observability(
                metrics_enabled,
                access_log_enabled,
                started_at,
                req_method,
                &route_label,
                req_path,
                status,
                0,
                request_id.as_deref(),
                peer_ip,
            );
            if allow_file_stream {
                return Ok(DispatchedHttpResponse::Stream {
                    status,
                    headers,
                    set_cookies,
                    stream,
                });
            }
            let mut drained = Vec::new();
            while let crate::native::chan::ChanTryRecv::Item(obj) = stream.channel.try_recv_stream() {
                if let Some(payload) = format_stream_item_payload(stream.kind, &obj) {
                    drained.extend_from_slice(&payload);
                }
            }
            let body_str = String::from_utf8_lossy(&drained).into_owned();
            let mut materialized = StructData::new(
                SCHEMA_HTTP_RESPONSE,
                1,
                if set_cookies.is_empty() { 2 } else { 3 },
            );
            materialized.set_scalar(0, status as u64);
            materialized.set_obj(0, Obj::str(body_str));
            materialized.set_obj(1, Obj::Map(Arc::new(headers)));
            if !set_cookies.is_empty() {
                materialized.set_obj(2, Obj::List(ListStorage::Obj(Arc::new(set_cookies))));
            }
            return Ok(DispatchedHttpResponse::Obj(Obj::Record(Arc::new(materialized))));
        }
        if allow_file_stream
            && self.host.routers[router_id].compress_enabled
            && !is_head
            && accepts_gzip(request_header_str(&source, "accept-encoding").as_deref())
            && let Ok((status, body, headers)) = self.extract_response_fields(&resp)
            && let Some((gz_body, gz_headers, set_cookies)) = make_compressed_response(
                status,
                body,
                headers,
                self.extract_response_set_cookies(&resp).to_vec(),
            )
        {
            record_http_observability(
                metrics_enabled,
                access_log_enabled,
                started_at,
                req_method,
                &route_label,
                req_path,
                status,
                gz_body.len() as u64,
                request_id.as_deref(),
                peer_ip,
            );
            return Ok(DispatchedHttpResponse::CompressedObj {
                status,
                body: gz_body,
                headers: gz_headers,
                set_cookies,
            });
        }
        if let Ok((status, body, _)) = self.extract_response_fields(&resp) {
            let wire_len = if is_head || status == 204 || status == 304 {
                0
            } else {
                body.len() as u64
            };
            record_http_observability(
                metrics_enabled,
                access_log_enabled,
                started_at,
                req_method,
                &route_label,
                req_path,
                status,
                wire_len,
                request_id.as_deref(),
                peer_ip,
            );
        }
        Ok(DispatchedHttpResponse::Obj(resp))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_http_route_handler(
        &mut self,
        module: &Module,
        s_top: usize,
        o_top: usize,
        handler: &Obj,
        query_plan: Option<u16>,
        body_json_plan: Option<u16>,
        guard: Option<&Obj>,
        auto_resp_kind: Option<u8>,
        req_obj: &Obj,
    ) -> Result<Obj, RuntimeError> {
        if guard.is_none() && query_plan.is_none() && body_json_plan.is_none() {
            if auto_resp_kind.is_none()
                && let Obj::Func(fid) = handler
                && let [
                    crate::vm::opcode::Op::LoadConstObj { dst_obj: r0, idx },
                    crate::vm::opcode::Op::ExtOp {
                        kind: crate::vm::opcode::EXT_HTTP_OP,
                        aux,
                        a: r1,
                        b: r0_b,
                        c: 0,
                    },
                    crate::vm::opcode::Op::ReturnObj { src: r1_b },
                ] = module.functions[*fid as usize].ops.as_ref()
                && r0 == r0_b
                && r1 == r1_b
                && matches!(*aux, HTTP_TEXT | HTTP_HTML | HTTP_JSON)
                && let Some(body @ Obj::Str(_)) = module.obj_consts.get(*idx as usize)
            {
                let ct = match *aux {
                    HTTP_TEXT => Some("text/plain; charset=utf-8"),
                    HTTP_HTML => Some("text/html; charset=utf-8"),
                    _ => Some("application/json"),
                };
                return Ok(make_response_with_body_obj(200, body.clone(), ct));
            }
            let raw_res = self.invoke_http_fn_raw(
                module,
                s_top,
                o_top,
                handler,
                std::slice::from_ref(req_obj),
            )?;
            return convert_auto_http_response(module, raw_res, auto_resp_kind);
        }

        let guard_ctx = if let Some(g) = guard {
            let res = self.invoke_http_fn(module, s_top, o_top, g, std::slice::from_ref(req_obj))?;
            if matches!(&res, Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_RESPONSE) {
                return Ok(res);
            }
            Some(res)
        } else {
            None
        };

        let mut call_args = Vec::with_capacity(4);
        call_args.push(req_obj.clone());

        if let Some(q_idx) = query_plan {
            let decoded_q = match decode_http_query_params(&module.http_query_plans[q_idx as usize], req_obj) {
                Ok(v) => v,
                Err(msg) => {
                    return Ok(make_response_obj(
                        400,
                        format!(r#"{{"error":"invalid_query","message":"{}"}}"#, json_escape_str(&msg)),
                        Some("application/json; charset=utf-8"),
                    ));
                }
            };
            let mut violations = Vec::new();
            self.validate_dyn_val(module, s_top, o_top, &decoded_q, "", &mut violations, 0)?;
            if !violations.is_empty() {
                return Ok(format_validation_error_response(&violations));
            }
            call_args.push(decoded_q);
        }

        if let Some(plan_idx) = body_json_plan {
            let body_str = match req_obj {
                Obj::Record(rec) => {
                    if rec.obj_len >= 7
                        && let Obj::Bytes(bytes) = rec.get_obj(6)
                        && std::str::from_utf8(bytes).is_err()
                    {
                        return Ok(make_response_obj(
                            400,
                            r#"{"error":"invalid_json","message":"Request body is not valid UTF-8"}"#,
                            Some("application/json; charset=utf-8"),
                        ));
                    }
                    match rec.get_obj(2) {
                        Obj::Str(s) => s.as_str(),
                        _ => "",
                    }
                }
                _ => "",
            };
            let decoded = match crate::native::json_decode::decode_json_with_plan(
                body_str,
                &module.json_plans[plan_idx as usize],
            ) {
                Ok(v) => v,
                Err(e) => {
                    let msg = json_escape_str(&e.message);
                    return Ok(make_response_obj(
                        400,
                        format!(r#"{{"error":"invalid_json","message":"{}"}}"#, msg),
                        Some("application/json; charset=utf-8"),
                    ));
                }
            };
            let mut violations = Vec::new();
            self.validate_dyn_val(module, s_top, o_top, &decoded, "", &mut violations, 0)?;
            if !violations.is_empty() {
                return Ok(format_validation_error_response(&violations));
            }
            call_args.push(decoded);
        }

        if let Some(ctx) = guard_ctx {
            call_args.push(ctx);
        }

        let raw_res = self.invoke_http_fn_raw(module, s_top, o_top, handler, &call_args)?;
        convert_auto_http_response(module, raw_res, auto_resp_kind)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_http_op(
        &mut self,
        module: &Module,
        s_base: usize,
        o_base: usize,
        s_top: usize,
        o_top: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            HTTP_TEXT => {
                let body = match &self.objs[o_base + b as usize] {
                    Obj::Str(_) => self.objs[o_base + b as usize].clone(),
                    _ => return Err(err_msg("Expected String in http.text()")),
                };
                self.objs[o_base + a as usize] =
                    make_response_with_body_obj(200, body, Some("text/plain; charset=utf-8"));
            }
            HTTP_HTML => {
                let body = match &self.objs[o_base + b as usize] {
                    Obj::Str(_) => self.objs[o_base + b as usize].clone(),
                    _ => return Err(err_msg("Expected String in http.html()")),
                };
                self.objs[o_base + a as usize] =
                    make_response_with_body_obj(200, body, Some("text/html; charset=utf-8"));
            }
            HTTP_JSON => {
                let body = match &self.objs[o_base + b as usize] {
                    Obj::Str(_) => self.objs[o_base + b as usize].clone(),
                    _ => return Err(err_msg("Expected String in http.json()")),
                };
                self.objs[o_base + a as usize] =
                    make_response_with_body_obj(200, body, Some("application/json"));
            }
            HTTP_RESPONSE => {
                let status = self.scalars[s_base + b as usize] as i64;
                let body = match &self.objs[o_base + c as usize] {
                    Obj::Str(_) => self.objs[o_base + c as usize].clone(),
                    _ => return Err(err_msg("Expected String in http.response()")),
                };
                self.objs[o_base + a as usize] = make_response_with_body_obj(status, body, None);
            }
            HTTP_ROUTER => {
                let id = self.host.routers.len();
                self.host.routers.push(RouterState::default());
                self.objs[o_base + a as usize] = make_router_obj(id as i64);
            }
            HTTP_ROUTE_GET
            | HTTP_ROUTE_POST
            | HTTP_ROUTE_PUT
            | HTTP_ROUTE_DELETE
            | HTTP_ROUTE_PATCH
            | HTTP_ROUTE_OPTIONS
            | HTTP_ROUTE_HEAD
            | HTTP_ROUTE_ANY => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let pattern = self.sys_str(o_base, b, "router.route()")?;
                let handler = self.objs[o_base + c as usize].clone();
                let method = match aux {
                    HTTP_ROUTE_GET => "GET",
                    HTTP_ROUTE_POST => "POST",
                    HTTP_ROUTE_PUT => "PUT",
                    HTTP_ROUTE_DELETE => "DELETE",
                    HTTP_ROUTE_PATCH => "PATCH",
                    HTTP_ROUTE_OPTIONS => "OPTIONS",
                    HTTP_ROUTE_HEAD => "HEAD",
                    _ => "*",
                };
                self.host.routers[rid]
                    .push_route(RouteEntry::new(method, &pattern, handler));
            }
            HTTP_ROUTE_BEFORE => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let handler = self.objs[o_base + b as usize].clone();
                self.host.routers[rid].before.push((None, handler));
            }
            HTTP_ROUTE_AFTER => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let handler = self.objs[o_base + b as usize].clone();
                self.host.routers[rid].after.push((None, handler));
            }
            HTTP_ROUTE_ON_START => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let handler = self.objs[o_base + b as usize].clone();
                self.host.routers[rid].on_start.push(handler);
            }
            HTTP_ROUTE_ON_STOP => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let handler = self.objs[o_base + b as usize].clone();
                self.host.routers[rid].on_stop.push(handler);
            }
            HTTP_ROUTE_GROUP_BEFORE => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let prefix = self.sys_str(o_base, b, "router group before")?.as_str().into();
                let handler = self.objs[o_base + c as usize].clone();
                self.host.routers[rid].before.push((Some(prefix), handler));
            }
            HTTP_ROUTE_GROUP_AFTER => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let prefix = self.sys_str(o_base, b, "router group after")?.as_str().into();
                let handler = self.objs[o_base + c as usize].clone();
                self.host.routers[rid].after.push((Some(prefix), handler));
            }
            HTTP_ROUTE_STATIC => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let url_prefix = self.sys_str(o_base, b, "router static")?.as_str().into();
                let dir_str = self.sys_str(o_base, c, "router static")?;
                self.host
                    .permissions
                    .check_read(dir_str.as_str())
                    .map_err(|e| err_msg(&e))?;
                let dir_path = dir_str.as_str().into();
                self.host.routers[rid].statics.push((url_prefix, dir_path));
            }
            HTTP_ROUTE_CORS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let origin = self.sys_str(o_base, b, "router cors")?.as_str().into();
                self.host.routers[rid].cors_origin = Some(origin);
            }
            HTTP_ROUTER_WORKERS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let count = self.scalars[s_base + b as usize] as i64;
                self.host.routers[rid].server_opts.workers = if count > 0 {
                    Some((count as usize).clamp(1, 256))
                } else {
                    None
                };
            }
            HTTP_ROUTER_TIMEOUTS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected packed args for Router.timeouts()"));
                };
                let idle_ms = packed.get_scalar(0) as i64;
                let header_ms = packed.get_scalar(1) as i64;
                let body_ms = packed.get_scalar(2) as i64;
                let opts = &mut self.host.routers[rid].server_opts;
                opts.idle_timeout_ms =
                    (idle_ms > 0).then(|| (idle_ms as u64).clamp(100, 300_000));
                opts.header_timeout_ms =
                    (header_ms > 0).then(|| (header_ms as u64).clamp(500, 300_000));
                opts.body_timeout_ms =
                    (body_ms > 0).then(|| (body_ms as u64).clamp(500, 600_000));
            }
            HTTP_ROUTER_MAX_CONNS_PER_IP => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let limit = self.scalars[s_base + b as usize] as i64;
                self.host.routers[rid].server_opts.max_conns_per_ip = if limit >= 0 {
                    Some(limit as usize)
                } else {
                    None
                };
            }
            HTTP_ROUTER_MAX_BODY => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let limit = self.scalars[s_base + b as usize] as i64;
                if limit <= 0 {
                    return Err(err_msg(
                        "Router.max_body(bytes) expects a positive byte limit",
                    ));
                }
                let clamped = usize::try_from(limit)
                    .unwrap_or(usize::MAX)
                    .clamp(MIN_CONFIG_BODY, MAX_CONFIG_BODY);
                self.host.routers[rid].server_opts.max_body_bytes = Some(clamped);
            }
            HTTP_ROUTER_TRUSTED_PROXIES => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let Obj::List(ListStorage::Obj(items)) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected [String] in Router.trusted_proxies()"));
                };
                let mut cidrs = Vec::with_capacity(items.len());
                let mut nets = Vec::with_capacity(items.len());
                for item in items.iter() {
                    let Obj::Str(s) = item else {
                        return Err(err_msg("Expected [String] in Router.trusted_proxies()"));
                    };
                    if let Some(net) = IpNet::parse(s.as_str()) {
                        nets.push(net);
                    }
                    cidrs.push(s.as_str().to_string());
                }
                let router = &mut self.host.routers[rid];
                router.server_opts.trusted_proxies = cidrs;
                router.trusted_nets = nets;
            }
            HTTP_ROUTER_RATE_LIMIT => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected packed args for Router.rate_limit()"));
                };
                let max_requests = packed.get_scalar(0) as i64;
                let window_ms = packed.get_scalar(1) as i64;
                if max_requests <= 0 || window_ms <= 0 {
                    return Err(err_msg(
                        "rate_limit max_requests and window_ms must be positive integers",
                    ));
                }
                let prefix = if packed.obj_len > 0 {
                    let Obj::Str(s) = packed.get_obj(0) else {
                        return Err(err_msg("Expected String prefix for router rate_limit"));
                    };
                    Some(s.as_str().into())
                } else {
                    None
                };
                self.host.routers[rid].rate_limits.push(RateLimitRule {
                    prefix,
                    max_requests: max_requests as u64,
                    window_ms: window_ms as u64,
                });
            }
            HTTP_ROUTER_COMPRESS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let enabled = self.scalars[s_base + b as usize] != 0;
                self.host.routers[rid].compress_enabled = enabled;
            }
            HTTP_ROUTER_METRICS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let path = self.sys_str(o_base, b, "Router.metrics()")?;
                if !path.as_str().starts_with('/') {
                    return Err(err_msg("Router.metrics path must start with '/'"));
                }
                self.host.routers[rid].metrics_path = Some(path.as_str().into());
            }
            HTTP_ROUTER_REQUEST_ID => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let enabled = self.scalars[s_base + b as usize] != 0;
                self.host.routers[rid].request_id_enabled = enabled;
            }
            HTTP_ROUTER_ACCESS_LOG => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let enabled = self.scalars[s_base + b as usize] != 0;
                self.host.routers[rid].access_log_enabled = enabled;
            }
            HTTP_ROUTE_TYPED_BODY => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                if let Some(last) = self.host.routers[rid].routes.last_mut() {
                    last.body_json_plan = Some(c);
                }
            }
            HTTP_ROUTE_GUARD => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let g = self.objs[o_base + b as usize].clone();
                let router = &mut self.host.routers[rid];
                if router.last_route_was_ws {
                    if let Some(last) = router.ws_routes.last_mut() {
                        last.guard = Some(g);
                    }
                } else if let Some(last) = router.routes.last_mut() {
                    last.guard = Some(g);
                }
            }
            HTTP_ROUTE_WS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let pat = self.sys_str(o_base, b, "Router.ws()")?;
                let handler = self.objs[o_base + c as usize].clone();
                self.host.routers[rid].push_ws_route(RouteEntry::new(
                    "GET",
                    pat.as_str(),
                    handler,
                ));
            }
            HTTP_ROUTER_WS_LIMITS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let mf = self.scalars[s_base + b as usize] as i64;
                let mm = self.scalars[s_base + c as usize] as i64;
                let router = &mut self.host.routers[rid];
                router.ws_max_frame_bytes =
                    clamp_ws_limit(if mf <= 0 { 0 } else { mf as usize }, DEFAULT_MAX_FRAME_BYTES);
                router.ws_max_message_bytes =
                    clamp_ws_limit(if mm <= 0 { 0 } else { mm as usize }, DEFAULT_MAX_MESSAGE_BYTES);
            }
            HTTP_ROUTER_WS_PROTOCOLS => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                let Obj::List(ListStorage::Obj(items)) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected [String] in Router.ws_protocols()"));
                };
                let mut protos = Vec::with_capacity(items.len());
                for item in items.iter() {
                    let Obj::Str(s) = item else {
                        return Err(err_msg("Expected [String] in Router.ws_protocols()"));
                    };
                    protos.push(s.as_str().to_string());
                }
                self.host.routers[rid].ws_protocols = protos;
            }
            HTTP_ROUTE_TYPED_QUERY => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                if let Some(last) = self.host.routers[rid].routes.last_mut() {
                    last.query_plan = Some(c);
                }
            }
            HTTP_ROUTE_AUTO_RESP => {
                let rid = self.extract_router_id(&self.objs[o_base + a as usize])?;
                if let Some(last) = self.host.routers[rid].routes.last_mut() {
                    last.auto_resp_kind = Some(c as u8);
                }
            }
            HTTP_OK_JSON | HTTP_STATUS_JSON => {
                let (status, val) = if aux == HTTP_OK_JSON {
                    (200i64, &self.objs[o_base + b as usize])
                } else {
                    (
                        self.scalars[s_base + b as usize] as i64,
                        &self.objs[o_base + c as usize],
                    )
                };
                let resp = match crate::native::json_encode::encode_json_obj(val, &module.struct_schemas) {
                    Ok(json_str) => make_response_obj(status, json_str, Some("application/json; charset=utf-8")),
                    Err(e) => make_response_obj(
                        500,
                        format!(r#"{{"error":"encode_error","message":"{}"}}"#, json_escape_str(&e.message)),
                        Some("application/json; charset=utf-8"),
                    ),
                };
                self.objs[o_base + a as usize] = resp;
            }
            HTTP_REDIRECT => {
                let status = self.scalars[s_base + b as usize] as i64;
                let url = self.sys_str(o_base, c, "http.redirect()")?;
                let mut hdrs = OrderedMap::with_capacity(1);
                hdrs.set(
                    MapKey::Str(header_key("location")),
                    MapVal::Obj(Obj::Str(url)),
                );
                let mut s = StructData::new(SCHEMA_HTTP_RESPONSE, 1, 2);
                s.set_scalar(0, status as u64);
                s.set_obj(0, Obj::str(""));
                s.set_obj(1, Obj::Map(Arc::new(hdrs)));
                self.objs[o_base + a as usize] = Obj::Record(Arc::new(s));
            }
            HTTP_NO_CONTENT => {
                self.objs[o_base + a as usize] = make_response_obj(204, "", None);
            }
            HTTP_REQ_HEADER | HTTP_REQ_PARAM | HTTP_REQ_QUERY_PARAM => {
                let Obj::Record(rec) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected http.Request"));
                };
                let key = self.sys_str(o_base, c, "Request lookup")?;
                let field_idx = match aux {
                    HTTP_REQ_HEADER => 3,
                    HTTP_REQ_QUERY_PARAM => 4,
                    _ => 5,
                };
                let found = match rec.raw_obj(field_idx) {
                    Obj::DeferredField(df) => {
                        if aux == HTTP_REQ_HEADER
                            && let Some(raw_headers) = df.as_raw_http_headers()
                        {
                            extract_raw_header_str(raw_headers, key.as_str())
                                .map(|s| Obj::str(s.as_ref()))
                        } else if aux == HTTP_REQ_QUERY_PARAM
                            && let Some(raw_query) = df.as_raw_http_query()
                        {
                            lookup_raw_query_param(raw_query, key.as_str()).map(Obj::str)
                        } else if aux != HTTP_REQ_HEADER
                            && let Some((ek, ev)) = df.as_single_map_entry()
                        {
                            if ek.as_str() == key.as_str() {
                                Some(ev.clone())
                            } else {
                                None
                            }
                        } else if let Obj::Map(map) = df.value() {
                            if aux == HTTP_REQ_HEADER {
                                lookup_header_map(map, key.as_str())
                            } else {
                                map.get(&MapKey::Str(key)).and_then(|v| match v {
                                    MapVal::Obj(o) => Some(o.clone()),
                                    _ => None,
                                })
                            }
                        } else {
                            None
                        }
                    }
                    _ => match rec.get_obj(field_idx) {
                        Obj::Map(map) => {
                            if aux == HTTP_REQ_HEADER {
                                lookup_header_map(map, key.as_str())
                            } else {
                                map.get(&MapKey::Str(key)).and_then(|v| match v {
                                    MapVal::Obj(o) => Some(o.clone()),
                                    _ => None,
                                })
                            }
                        }
                        _ => None,
                    },
                };
                self.objs[o_base + a as usize] = found.unwrap_or(Obj::Empty);
            }
            HTTP_GET_JSON => {
                let Obj::Record(packed) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected packed get_json args"));
                };
                let plan_idx = packed.get_scalar(0) as usize;
                let mut url = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Expected String URL in http.get_json()")),
                };
                if let Obj::Map(qmap) = packed.get_obj(1)
                    && !qmap.is_empty()
                    && let Obj::Str(qs) = crate::native::url::encode_query_map(qmap)
                {
                    if url.contains('?') {
                        url.push('&');
                    } else {
                        url.push('?');
                    }
                    url.push_str(qs.as_str());
                }
                let hdrs = vec![("Accept".to_string(), "application/json".to_string())];
                let resp = http_client_request_checked(
                    "GET",
                    &url,
                    "",
                    &hdrs,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
                let out = match &resp {
                    Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_RESPONSE => {
                        let body = match rec.get_obj(0) {
                            Obj::Str(s) => s.as_str(),
                            _ => "",
                        };
                        match crate::native::json_decode::decode_json_with_plan(
                            body,
                            &module.json_plans[plan_idx],
                        ) {
                            Ok(v) => v,
                            Err(e) => make_http_error("decode_error", &e.message),
                        }
                    }
                    _ => resp,
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_POST_JSON => {
                let url = self.sys_str(o_base, b, "http.post_json()")?;
                let val = &self.objs[o_base + c as usize];
                let out = match crate::native::json_encode::encode_json_obj(val, &module.struct_schemas) {
                    Ok(body) => {
                        let hdrs = vec![
                            ("Content-Type".to_string(), "application/json".to_string()),
                            ("Accept".to_string(), "application/json".to_string()),
                        ];
                        http_client_request_checked(
                            "POST",
                            url.as_str(),
                            &body,
                            &hdrs,
                            &self.host.permissions,
                        )
                        .map_err(|e| err_msg(&e))?
                    }
                    Err(e) => make_http_error("encode_error", &e.message),
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_CLIENT_NEW => {
                let base_url = self.sys_str(o_base, b, "http.client()")?.as_str().to_string();
                let cid = self.host.http_clients.len();
                self.host.http_clients.push(HttpClientState::new(base_url));
                self.objs[o_base + a as usize] = make_http_client_obj(cid);
            }
            HTTP_CLIENT_HEADER => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed Client.header args"));
                };
                let name = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.header name must be String")),
                };
                let value = match packed.get_obj(1) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.header value must be String")),
                };
                let mut next = self.host.http_clients[cid].clone();
                next.set_header(name, value);
                let new_cid = self.host.http_clients.len();
                self.host.http_clients.push(next);
                self.objs[o_base + a as usize] = make_http_client_obj(new_cid);
            }
            HTTP_CLIENT_TIMEOUT => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let ms = self.scalars[s_base + c as usize] as i64;
                let mut next = self.host.http_clients[cid].clone();
                next.timeout_ms = ms;
                let new_cid = self.host.http_clients.len();
                self.host.http_clients.push(next);
                self.objs[o_base + a as usize] = make_http_client_obj(new_cid);
            }
            HTTP_CLIENT_BASE_URL => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let base_url = self.sys_str(o_base, c, "Client.base_url()")?.as_str().to_string();
                let mut next = self.host.http_clients[cid].clone();
                next.base_url = base_url;
                let new_cid = self.host.http_clients.len();
                self.host.http_clients.push(next);
                self.objs[o_base + a as usize] = make_http_client_obj(new_cid);
            }
            HTTP_CLIENT_DENY_PRIVATE => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let deny = self.scalars[s_base + c as usize] != 0;
                let mut next = self.host.http_clients[cid].clone();
                next.deny_private_addrs = deny;
                let new_cid = self.host.http_clients.len();
                self.host.http_clients.push(next);
                self.objs[o_base + a as usize] = make_http_client_obj(new_cid);
            }
            HTTP_CLIENT_PIN_SHA256 => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let pin_raw = self
                    .sys_str(o_base, c, "Client.pin_sha256()")?
                    .as_str()
                    .to_string();
                let mut next = self.host.http_clients[cid].clone();
                match crate::native::tls::verify::parse_sha256_pin(&pin_raw) {
                    Ok(digest) => next.tls_pins.push(digest),
                    Err(msg) => {
                        if next.tls_pin_err.is_none() {
                            next.tls_pin_err = Some(msg);
                        }
                    }
                }
                let new_cid = self.host.http_clients.len();
                self.host.http_clients.push(next);
                self.objs[o_base + a as usize] = make_http_client_obj(new_cid);
            }
            HTTP_CLIENT_REQUEST => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed Client.request args"));
                };
                if let Some(pin_err) = &self.host.http_clients[cid].tls_pin_err {
                    self.objs[o_base + a as usize] = make_http_error("tls_error", pin_err.as_str());
                    return Ok(());
                }
                let method = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.request method must be String")),
                };
                let path = match packed.get_obj(1) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.request path must be String")),
                };
                let body = match packed.get_obj(2) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => String::new(),
                };
                let mut hdrs = self.host.http_clients[cid].default_headers.clone();
                if let Obj::Map(extra) = packed.get_obj(3) {
                    for (k, v) in &extra.entries {
                        if let (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs))) = (k, v) {
                            if let Some((_, existing)) = hdrs
                                .iter_mut()
                                .find(|(hk, _)| hk.eq_ignore_ascii_case(ks.as_str()))
                            {
                                *existing = vs.as_str().to_string();
                            } else {
                                hdrs.push((ks.as_str().to_string(), vs.as_str().to_string()));
                            }
                        }
                    }
                }
                let full_url = resolve_client_url(&self.host.http_clients[cid].base_url, &path);
                let timeout_ms = self.host.http_clients[cid].timeout_ms;
                let deny_private = self.host.http_clients[cid].deny_private_addrs;
                let tls_pins = self.host.http_clients[cid].tls_pins.clone();
                let pool = Arc::clone(&self.host.http_clients[cid].pool);
                let resp = crate::native::http::http_client_pooled_request_with_options_and_pins_checked(
                    &method,
                    &full_url,
                    &body,
                    &hdrs,
                    timeout_ms,
                    &pool,
                    deny_private,
                    &tls_pins,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
                self.objs[o_base + a as usize] = resp;
            }
            HTTP_CLIENT_GET_JSON => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed Client.get_json args"));
                };
                if let Some(pin_err) = &self.host.http_clients[cid].tls_pin_err {
                    self.objs[o_base + a as usize] = make_http_error("tls_error", pin_err.as_str());
                    return Ok(());
                }
                let plan_idx = packed.get_scalar(0) as usize;
                let path = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.get_json path must be String")),
                };
                let mut full_url = resolve_client_url(&self.host.http_clients[cid].base_url, &path);
                if let Obj::Map(qmap) = packed.get_obj(1)
                    && !qmap.is_empty()
                    && let Obj::Str(qs) = crate::native::url::encode_query_map(qmap)
                {
                    if full_url.contains('?') {
                        full_url.push('&');
                    } else {
                        full_url.push('?');
                    }
                    full_url.push_str(qs.as_str());
                }
                let mut hdrs = self.host.http_clients[cid].default_headers.clone();
                if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
                    hdrs.push(("Accept".to_string(), "application/json".to_string()));
                }
                let timeout_ms = self.host.http_clients[cid].timeout_ms;
                let deny_private = self.host.http_clients[cid].deny_private_addrs;
                let tls_pins = self.host.http_clients[cid].tls_pins.clone();
                let pool = Arc::clone(&self.host.http_clients[cid].pool);
                let resp = crate::native::http::http_client_pooled_request_with_options_and_pins_checked(
                    "GET",
                    &full_url,
                    "",
                    &hdrs,
                    timeout_ms,
                    &pool,
                    deny_private,
                    &tls_pins,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
                let out = match &resp {
                    Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_RESPONSE => {
                        let body = match rec.get_obj(0) {
                            Obj::Str(s) => s.as_str(),
                            _ => "",
                        };
                        match crate::native::json_decode::decode_json_with_plan(
                            body,
                            &module.json_plans[plan_idx],
                        ) {
                            Ok(v) => v,
                            Err(e) => make_http_error("decode_error", &e.message),
                        }
                    }
                    _ => resp,
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_CLIENT_POST_JSON => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed Client.post_json args"));
                };
                if let Some(pin_err) = &self.host.http_clients[cid].tls_pin_err {
                    self.objs[o_base + a as usize] = make_http_error("tls_error", pin_err.as_str());
                    return Ok(());
                }
                let path = match packed.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("Client.post_json path must be String")),
                };
                let val = packed.get_obj(1);
                let out = match crate::native::json_encode::encode_json_obj(val, &module.struct_schemas) {
                    Ok(body) => {
                        let mut hdrs = self.host.http_clients[cid].default_headers.clone();
                        if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                            hdrs.push(("Content-Type".to_string(), "application/json".to_string()));
                        }
                        if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
                            hdrs.push(("Accept".to_string(), "application/json".to_string()));
                        }
                        let full_url = resolve_client_url(&self.host.http_clients[cid].base_url, &path);
                        let timeout_ms = self.host.http_clients[cid].timeout_ms;
                        let deny_private = self.host.http_clients[cid].deny_private_addrs;
                        let tls_pins = self.host.http_clients[cid].tls_pins.clone();
                        let pool = Arc::clone(&self.host.http_clients[cid].pool);
                        crate::native::http::http_client_pooled_request_with_options_and_pins_checked(
                            "POST",
                            &full_url,
                            &body,
                            &hdrs,
                            timeout_ms,
                            &pool,
                            deny_private,
                            &tls_pins,
                            &self.host.permissions,
                        )
                        .map_err(|e| err_msg(&e))?
                    }
                    Err(e) => make_http_error("encode_error", &e.message),
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_CLIENT_CLOSE => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                self.host.http_clients[cid].pool.clear();
                self.objs[o_base + a as usize] = Obj::Empty;
            }
            HTTP_CLIENT_POOL_STATS => {
                let cid = self.extract_client_id(&self.objs[o_base + b as usize])?;
                let idle = self.host.http_clients[cid].pool.idle_count() as i64;
                let mut m = OrderedMap::with_capacity(1);
                m.set(
                    MapKey::Str(Arc::new("idle".into())),
                    MapVal::Scalar(idle as u64),
                );
                self.objs[o_base + a as usize] = Obj::Map(Arc::new(m));
            }
            HTTP_DISPATCH => {
                let rid = self.extract_router_id(&self.objs[o_base + b as usize])?;
                let req_obj = self.objs[o_base + c as usize].clone();
                let resp = self.dispatch_router_request(module, s_top, o_top, rid, req_obj)?;
                self.objs[o_base + a as usize] = resp;
            }
            HTTP_SERVE => {
                let rid = self.extract_router_id(&self.objs[o_base + b as usize])?;
                let addr = self.sys_str(o_base, c, "router.serve()")?;
                self.host
                    .permissions
                    .check_net_addr(addr.as_str())
                    .map_err(|e| err_msg(&e))?;
                if !module.on_start_funcs.is_empty()
                    && !self.host.lifecycle_started
                    && let Err(msg) = self.run_module_on_start(module, s_top, o_top)
                {
                    self.objs[o_base + a as usize] = make_http_error("startup_error", msg);
                    return Ok(());
                }
                let on_start_hooks = self.host.routers[rid].on_start.clone();
                for hook in on_start_hooks {
                    match self.invoke_zero_arg_cb(module, s_top, o_top, &hook, 0) {
                        Ok(obj)
                            if crate::native::validation::is_err_or_nil_obj(module, &obj)
                                && !matches!(obj, Obj::Empty) =>
                        {
                            self.objs[o_base + a as usize] = make_http_error(
                                "startup_error",
                                format!("router on_start hook failed: {}", obj.format_obj()),
                            );
                            return Ok(());
                        }
                        Ok(_) => {}
                        Err(e) => {
                            self.objs[o_base + a as usize] =
                                make_http_error("startup_error", e.message);
                            return Ok(());
                        }
                    }
                }
                crate::vm::exec_map::flush_stdout();
                let listener = match TcpListener::bind(addr.as_str()) {
                    Ok(l) => l,
                    Err(e) => {
                        self.objs[o_base + a as usize] = make_http_error("bind_error", e.to_string());
                        return Ok(());
                    }
                };
                let _ = self.host.routers[rid].reset_cancel_token();
                let stop_flag = Arc::clone(&self.host.routers[rid].stop_flag);
                let shared_mod = self
                    .host
                    .shared_module
                    .get_or_insert_with(|| Arc::new(module.clone()))
                    .clone();
                serve_http_listener(
                    shared_mod,
                    self.host.routers.clone(),
                    self.host.http_clients.clone(),
                    self.host.db_pools.clone(),
                    self.host.db_pool_free.clone(),
                    Arc::clone(&self.host.spawn_tracker),
                    self.script_args.clone(),
                    Arc::clone(&self.host.permissions),
                    self.host.password_hash_gate.clone(),
                    rid,
                    listener,
                    stop_flag,
                    true,
                );
                self.host.routers[rid].cancel_active();
                if self.host.spawn_tracker.active_count() > 0 {
                    self.host
                        .spawn_tracker
                        .wait_idle(Duration::from_secs(5));
                }
                let mut stop_err: Option<String> = None;
                let on_stop_hooks = self.host.routers[rid].on_stop.clone();
                for hook in on_stop_hooks {
                    match self.invoke_zero_arg_cb(module, s_top, o_top, &hook, 0) {
                        Ok(obj)
                            if crate::native::validation::is_err_or_nil_obj(module, &obj)
                                && !matches!(obj, Obj::Empty) =>
                        {
                            if stop_err.is_none() {
                                stop_err = Some(format!(
                                    "router on_stop hook failed: {}",
                                    obj.format_obj()
                                ));
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            if stop_err.is_none() {
                                stop_err = Some(e.message);
                            }
                        }
                    }
                }
                if !module.on_stop_funcs.is_empty()
                    && !self.host.lifecycle_stopped
                    && let Err(msg) = self.run_module_on_stop(module, s_top, o_top)
                    && stop_err.is_none()
                {
                    stop_err = Some(msg);
                }
                crate::vm::exec_map::flush_stdout();
                self.objs[o_base + a as usize] = match stop_err {
                    Some(msg) => make_http_error("shutdown_error", msg),
                    None => Obj::Empty,
                };
            }
            HTTP_STOP => {
                let rid = self.extract_router_id(&self.objs[o_base + b as usize])?;
                self.host.routers[rid].cancel_active();
                self.host.routers[rid].stop_flag.store(true, Ordering::Release);
                if let Ok(guard) = self.host.routers[rid].listen_addr.lock()
                    && let Some(mut addr) = *guard
                {
                    if addr.ip().is_unspecified() {
                        addr.set_ip(if addr.is_ipv4() {
                            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        } else {
                            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                        });
                    }
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
                }
                self.objs[o_base + a as usize] = Obj::Empty;
            }
            HTTP_GET => {
                let url = match &self.objs[o_base + b as usize] {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.get expects String url")),
                };
                self.objs[o_base + a as usize] = http_client_request_checked(
                    "GET",
                    &url,
                    "",
                    &[],
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
            }
            HTTP_POST => {
                let url = match &self.objs[o_base + b as usize] {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.post expects String url")),
                };
                let body = match &self.objs[o_base + c as usize] {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.post expects String body")),
                };
                self.objs[o_base + a as usize] = http_client_request_checked(
                    "POST",
                    &url,
                    &body,
                    &[],
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
            }
            HTTP_REQUEST | HTTP_REQUEST_TIMEOUT => {
                let req = extract_packed_request(&self.objs[o_base + b as usize])?;
                self.objs[o_base + a as usize] = if aux == HTTP_REQUEST_TIMEOUT {
                    let timeout_ms = self.scalars[s_base + c as usize] as i64;
                    http_client_request_with_timeout_checked(
                        &req.method,
                        &req.url,
                        &req.body,
                        &req.headers,
                        timeout_ms,
                        &self.host.permissions,
                    )
                    .map_err(|e| err_msg(&e))?
                } else {
                    http_client_request_checked(
                        &req.method,
                        &req.url,
                        &req.body,
                        &req.headers,
                        &self.host.permissions,
                    )
                    .map_err(|e| err_msg(&e))?
                };
            }
            HTTP_GET_BYTES => {
                let url = match &self.objs[o_base + b as usize] {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.get_bytes expects String url")),
                };
                self.objs[o_base + a as usize] = http_client_bytes_request_checked(
                    "GET",
                    &url,
                    &[],
                    &[],
                    30_000,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
            }
            HTTP_REQUEST_BYTES => {
                let Obj::Record(sd) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("http.request_bytes expects packed request args"));
                };
                if sd.schema_id != SCHEMA_HTTP_REQUEST {
                    return Err(err_msg("http.request_bytes expects packed request args"));
                }
                let method = match sd.get_obj(0) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.request_bytes expects String method")),
                };
                let url = match sd.get_obj(1) {
                    Obj::Str(s) => s.as_str().to_string(),
                    _ => return Err(err_msg("http.request_bytes expects String url")),
                };
                let converted;
                let body_bytes = match sd.get_obj(2) {
                    Obj::Bytes(bytes) => bytes.as_slice(),
                    Obj::List(ListStorage::Int(items)) => {
                        let mut bytes = Vec::with_capacity(items.len());
                        for &v in items.iter() {
                            match u8::try_from(v) {
                                Ok(byte) => bytes.push(byte),
                                Err(_) => {
                                    self.objs[o_base + a as usize] = make_http_error(
                                        "invalid_body",
                                        format!("byte value {} out of range 0..=255", v),
                                    );
                                    return Ok(());
                                }
                            }
                        }
                        converted = bytes;
                        &converted
                    }
                    _ => return Err(err_msg("http.request_bytes expects Bytes or [Int] body")),
                };
                let hdrs = extract_header_pairs(sd.get_obj(3));
                self.objs[o_base + a as usize] = http_client_bytes_request_checked(
                    &method,
                    &url,
                    body_bytes,
                    &hdrs,
                    30_000,
                    &self.host.permissions,
                )
                .map_err(|e| err_msg(&e))?;
            }
            HTTP_COOKIE_NEW => {
                let name = self.sys_str(o_base, b, "http.cookie()")?;
                let value = self.sys_str(o_base, c, "http.cookie()")?;
                self.objs[o_base + a as usize] = make_cookie_obj(name.as_str(), value.as_str());
            }
            HTTP_COOKIE_PATH | HTTP_COOKIE_DOMAIN | HTTP_COOKIE_SAME_SITE => {
                let val = self.sys_str(o_base, c, "Cookie attribute")?;
                let slot = match aux {
                    HTTP_COOKIE_PATH => 2,
                    HTTP_COOKIE_DOMAIN => 3,
                    _ => 4,
                };
                self.objs[o_base + a as usize] =
                    cookie_with_str(&self.objs[o_base + b as usize], slot, val.as_str())
                        .map_err(|e| err_msg(&e))?;
            }
            HTTP_COOKIE_MAX_AGE => {
                let secs = self.scalars[s_base + c as usize] as i64;
                self.objs[o_base + a as usize] =
                    cookie_with_max_age(&self.objs[o_base + b as usize], secs)
                        .map_err(|e| err_msg(&e))?;
            }
            HTTP_COOKIE_HTTP_ONLY | HTTP_COOKIE_SECURE => {
                let flag = self.scalars[s_base + c as usize] != 0;
                let slot = if aux == HTTP_COOKIE_HTTP_ONLY { 1 } else { 2 };
                self.objs[o_base + a as usize] =
                    cookie_with_bool(&self.objs[o_base + b as usize], slot, flag)
                        .map_err(|e| err_msg(&e))?;
            }
            HTTP_RESP_SET_COOKIE => {
                let hdr_res = format_set_cookie_header(&self.objs[o_base + c as usize])
                    .map_err(|e| err_msg(&e))?;
                self.objs[o_base + a as usize] = match hdr_res {
                    Ok(hdr) => response_with_set_cookie(&self.objs[o_base + b as usize], hdr)
                        .map_err(|e| err_msg(&e))?,
                    Err(http_err) => http_err,
                };
            }
            HTTP_RESP_CLEAR_COOKIE => {
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed clear_cookie args"));
                };
                let Obj::Str(name) = packed.get_obj(0) else {
                    return Err(err_msg("Response.clear_cookie() expects String name"));
                };
                let Obj::Str(path) = packed.get_obj(1) else {
                    return Err(err_msg("Response.clear_cookie() expects String path"));
                };
                self.objs[o_base + a as usize] =
                    match format_clear_cookie_header(name.as_str(), path.as_str()) {
                        Ok(hdr) => response_with_set_cookie(&self.objs[o_base + b as usize], hdr)
                            .map_err(|e| err_msg(&e))?,
                        Err(http_err) => http_err,
                    };
            }
            HTTP_RESP_COOKIES | HTTP_RESP_COOKIE => {
                let Obj::Record(rec) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected http.Response"));
                };
                if rec.schema_id != SCHEMA_HTTP_RESPONSE {
                    return Err(err_msg("Expected http.Response"));
                }
                self.objs[o_base + a as usize] = if aux == HTTP_RESP_COOKIES {
                    parse_response_cookies_map(rec)
                } else {
                    let name = self.sys_str(o_base, c, "Response.cookie()")?;
                    lookup_response_cookie(rec, name.as_str())
                };
            }
            HTTP_REQ_COOKIES | HTTP_REQ_COOKIE => {
                let Obj::Record(rec) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected http.Request"));
                };
                if rec.schema_id != SCHEMA_HTTP_REQUEST {
                    return Err(err_msg("Expected http.Request"));
                }
                let out = match rec.raw_obj(3) {
                    Obj::DeferredField(df) if df.as_raw_http_headers().is_some() => {
                        let raw_hdrs = df.as_raw_http_headers().unwrap();
                        if aux == HTTP_REQ_COOKIES {
                            parse_raw_request_cookies_map(raw_hdrs)
                        } else {
                            let name = self.sys_str(o_base, c, "Request.cookie()")?;
                            lookup_raw_request_cookie(raw_hdrs, name.as_str())
                        }
                    }
                    _ => match rec.get_obj(3) {
                        Obj::Map(hdrs) => {
                            if aux == HTTP_REQ_COOKIES {
                                parse_request_cookies_map(hdrs)
                            } else {
                                let name = self.sys_str(o_base, c, "Request.cookie()")?;
                                lookup_request_cookie(hdrs, name.as_str())
                            }
                        }
                        _ => {
                            if aux == HTTP_REQ_COOKIES {
                                Obj::Map(Arc::new(OrderedMap::new()))
                            } else {
                                Obj::Empty
                            }
                        }
                    },
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_REQ_FORM | HTTP_REQ_FORM_ALL => {
                let Obj::Record(rec) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected http.Request"));
                };
                if rec.schema_id != SCHEMA_HTTP_REQUEST {
                    return Err(err_msg("Expected http.Request"));
                }
                let ct = request_content_type(rec);
                let body = request_body_slice(rec);
                let parsed = if aux == HTTP_REQ_FORM {
                    parse_urlencoded_form_ct(ct.as_deref(), &body)
                } else {
                    parse_urlencoded_form_all_ct(ct.as_deref(), &body)
                };
                self.objs[o_base + a as usize] = match parsed {
                    Ok(v) | Err(v) => v,
                };
            }
            HTTP_REQ_MULTIPART => {
                let Obj::Record(rec) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected http.Request"));
                };
                if rec.schema_id != SCHEMA_HTTP_REQUEST {
                    return Err(err_msg("Expected http.Request"));
                }
                let Obj::Record(limits) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed multipart limits"));
                };
                let raw_max_bytes = limits.get_scalar(0) as i64;
                let raw_max_parts = limits.get_scalar(1) as i64;
                let out = if raw_max_bytes <= 0 || raw_max_parts <= 0 {
                    make_http_error("invalid_multipart", "Multipart limits must be positive")
                } else {
                    let ct = request_content_type(rec);
                    let body = request_body_slice(rec);
                    match parse_multipart_form_ct(
                        ct.as_deref(),
                        &body,
                        raw_max_bytes as usize,
                        raw_max_parts as usize,
                    ) {
                        Ok(v) | Err(v) => v,
                    }
                };
                self.objs[o_base + a as usize] = out;
            }
            HTTP_MULTIPART_FIELDS_ALL => {
                let name = self.sys_str(o_base, c, "MultipartForm.fields_all()")?;
                self.objs[o_base + a as usize] =
                    multipart_fields_all(&self.objs[o_base + b as usize], name.as_str())
                        .map_err(|e| err_msg(&e))?;
            }
            HTTP_SSE => {
                let Some(ch) = crate::native::chan::extract_chan(&self.objs[o_base + b as usize])
                else {
                    return Err(err_msg("Expected Chan<SseEvent> in http.sse()"));
                };
                let raw_ka = self.scalars[s_base + c as usize] as i64;
                let keep_alive_ms = if raw_ka <= 0 { 0 } else { raw_ka as u64 };
                self.objs[o_base + a as usize] =
                    make_stream_response_obj(ch, true, keep_alive_ms, "text/event-stream");
            }
            HTTP_STREAM => {
                let Some(ch) = crate::native::chan::extract_chan(&self.objs[o_base + b as usize])
                else {
                    return Err(err_msg("Expected Chan in http.stream()"));
                };
                let ct = match &self.objs[o_base + c as usize] {
                    Obj::Str(s) if !s.as_str().is_empty() => s.as_str(),
                    _ => "application/octet-stream",
                };
                self.objs[o_base + a as usize] =
                    make_stream_response_obj(ch, false, 0, ct);
            }
            _ => return Err(err_msg("Unknown http sub-op")),
        }
        Ok(())
    }
}

struct PackedRequestArgs {
    method: String,
    url: String,
    body: String,
    headers: Vec<(String, String)>,
}

fn extract_packed_request(obj: &Obj) -> Result<PackedRequestArgs, RuntimeError> {
    let Obj::Record(sd) = obj else {
        return Err(err_msg("http.request expects packed request args"));
    };
    if sd.schema_id != SCHEMA_HTTP_REQUEST {
        return Err(err_msg("http.request expects packed request args"));
    }
    let method = match sd.get_obj(0) {
        Obj::Str(s) => s.as_str().to_string(),
        _ => return Err(err_msg("http.request expects String method")),
    };
    let url = match sd.get_obj(1) {
        Obj::Str(s) => s.as_str().to_string(),
        _ => return Err(err_msg("http.request expects String url")),
    };
    let body = match sd.get_obj(2) {
        Obj::Str(s) => s.as_str().to_string(),
        _ => return Err(err_msg("http.request expects String body")),
    };
    let hdrs = extract_header_pairs(sd.get_obj(3));
    Ok(PackedRequestArgs {
        method,
        url,
        body,
        headers: hdrs,
    })
}

fn extract_header_pairs(obj: &Obj) -> Vec<(String, String)> {
    let mut hdrs = Vec::new();
    if let Obj::Map(m) = obj {
        for (k, v) in m.entries.iter() {
            if let (crate::vm::value::MapKey::Str(ks), crate::vm::value::MapVal::Obj(Obj::Str(vs))) = (k, v) {
                hdrs.push((ks.as_str().to_string(), vs.as_str().to_string()));
            }
        }
    }
    hdrs
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
struct PrefixedDeadlineReader {
    prefix: Vec<u8>,
    pos: usize,
    inner: crate::native::http::TcpDeadlineStream,
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
impl std::io::Read for PrefixedDeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.pos);
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
impl crate::native::http::DeadlineSource for PrefixedDeadlineReader {
    fn set_idle(&mut self, idle_timeout: Duration, header_timeout: Duration) {
        self.inner.set_idle(idle_timeout, header_timeout);
    }
    fn arm_deadline(&mut self, timeout: Duration) {
        self.inner.arm_deadline(timeout);
    }
    fn has_deadline(&self) -> bool {
        self.inner.has_deadline()
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
#[allow(clippy::too_many_arguments)]
fn serve_connection_isolated(
    vm: &mut Vm,
    module: &Module,
    rid: usize,
    stream: TcpStream,
    permit: IpConnPermit,
    idle_timeout: Duration,
    header_timeout: Duration,
    body_timeout: Duration,
    max_body: usize,
    grpc: Option<Arc<crate::vm::exec_grpc::GrpcServerState>>,
) {
    let mut permit = Some(permit);
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serve_connection(
            vm,
            module,
            rid,
            stream,
            &mut permit,
            idle_timeout,
            header_timeout,
            body_timeout,
            max_body,
            grpc,
        );
    }))
    .is_err()
    {
        eprintln!("[http] worker recovered from request panic");
        vm.frame_depth = 0;
        let obj_len = vm.objs.len();
        vm.clear_obj_range(0, obj_len);
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
#[allow(clippy::too_many_arguments)]
fn serve_connection(
    vm: &mut Vm,
    module: &Module,
    rid: usize,
    mut stream: TcpStream,
    permit: &mut Option<IpConnPermit>,
    idle_timeout: Duration,
    header_timeout: Duration,
    body_timeout: Duration,
    max_body: usize,
    grpc: Option<Arc<crate::vm::exec_grpc::GrpcServerState>>,
) {
    use std::io::{Read as _, Write as _};

    #[cfg(not(windows))]
    let _ = stream.set_read_timeout(Some(header_timeout));
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut initial_prefix = Vec::new();
    if let Some(ref grpc_srv) = grpc {
        let preface = crate::native::http2::PREFACE;
        let mut buf = [0u8; 24];
        let mut filled = 0usize;
        let _ = stream.set_read_timeout(Some(header_timeout));
        while filled < preface.len() {
            match stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    initial_prefix.extend_from_slice(&buf[..filled]);
                    break;
                }
                Ok(n) => {
                    let end = filled + n;
                    if buf[filled..end] != preface[filled..end] {
                        initial_prefix.extend_from_slice(&buf[..end]);
                        break;
                    }
                    filled = end;
                    if filled == preface.len() {
                        if let Some(p) = permit.take() {
                            grpc_srv.handoff_h2_connection(
                                stream,
                                Vec::new(),
                                peer_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                                p,
                            );
                        }
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = std::io::BufReader::new(PrefixedDeadlineReader {
        prefix: initial_prefix,
        pos: 0,
        inner: crate::native::http::TcpDeadlineStream::new(stream, header_timeout),
    });
    let mut writer = std::io::BufWriter::new(writer_stream);
    let mut req_count: usize = 0;
    loop {
        let idle = if req_count == 0 {
            header_timeout
        } else {
            idle_timeout
        };
        match crate::native::http::read_http_request_deadline_with_limit(
            &mut reader,
            idle,
            header_timeout,
            body_timeout,
            max_body,
        ) {
            Ok(raw) => {
                req_count += 1;
                let head_only = raw.method.eq_ignore_ascii_case("HEAD");
                let keep_alive = raw.keep_alive && req_count < HTTP_MAX_KEEPALIVE_REQUESTS;
                let req_obj = raw.into_request_obj();
                match vm.dispatch_router_request_with_peer(module, 0, 0, rid, peer_ip, req_obj, true) {
                    Ok(DispatchedHttpResponse::Obj(resp_obj)) => {
                        let Ok((status, body, headers)) = vm.extract_response_fields(&resp_obj) else {
                            write_error_response(&mut writer, 500, "Internal Server Error");
                            break;
                        };
                        let extra_cookies = vm.extract_response_set_cookies(&resp_obj);
                        if let Err(err) = write_http_response_ext_with_cookies(
                            &mut writer,
                            status,
                            body,
                            headers,
                            extra_cookies,
                            keep_alive,
                            head_only,
                        ) {
                            if err.kind() == std::io::ErrorKind::InvalidInput {
                                write_error_response(&mut writer, 500, "Internal Server Error");
                            }
                            break;
                        }
                    }
                    Ok(DispatchedHttpResponse::CompressedObj {
                        status,
                        body,
                        headers,
                        set_cookies,
                    }) => {
                        if let Err(err) = write_http_response_bytes_with_cookies(
                            &mut writer,
                            status,
                            &body,
                            Some(&headers),
                            &set_cookies,
                            keep_alive,
                            head_only,
                        ) {
                            if err.kind() == std::io::ErrorKind::InvalidInput {
                                write_error_response(&mut writer, 500, "Internal Server Error");
                            }
                            break;
                        }
                    }
                    Ok(DispatchedHttpResponse::StaticFile {
                        status,
                        headers,
                        set_cookies,
                        mut file,
                        len,
                    }) => {
                        if let Err(err) = write_http_file_response_with_cookies(
                            &mut writer,
                            status,
                            file.as_mut(),
                            len,
                            Some(&headers),
                            &set_cookies,
                            keep_alive,
                            head_only,
                        ) {
                            if err.kind() == std::io::ErrorKind::InvalidInput {
                                write_error_response(&mut writer, 500, "Internal Server Error");
                            }
                            break;
                        }
                    }
                    Ok(DispatchedHttpResponse::Stream {
                        status,
                        headers,
                        set_cookies,
                        stream,
                    }) => {
                        let Some(_shutdown) = stream.close_on_shutdown(&vm.host.cancel_token) else {
                            break;
                        };
                        stream_connection_blocking(
                            &mut writer,
                            status,
                            &headers,
                            &set_cookies,
                            stream,
                            head_only,
                            &vm.host.routers[rid].stop_flag,
                        );
                        break;
                    }
                    Ok(DispatchedHttpResponse::WsUpgrade { head_101, state }) => {
                        if writer.write_all(&head_101).is_err() || writer.flush().is_err() {
                            state.mark_closed();
                            break;
                        }
                        if let Ok(ws_tcp) = writer.get_ref().try_clone() {
                            struct WsDriverGuard {
                                _permit_task: crate::vm::SpawnPermit,
                                _permit: Option<IpConnPermit>,
                            }

                            let ws_stop = Arc::clone(&vm.host.routers[rid].stop_flag);
                            let ws_permit_task = vm.host.spawn_tracker.reserve_transport();
                            let ws_state = Arc::clone(&state);
                            let ws_permit = permit.take();
                            let spawn_res = std::thread::Builder::new()
                                .name("conduit-ws-io".into())
                                .spawn(move || {
                                    let _guard = WsDriverGuard {
                                        _permit_task: ws_permit_task,
                                        _permit: ws_permit,
                                    };
                                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || {
                                            drive_ws_connection_blocking(
                                                ws_tcp,
                                                &ws_state,
                                                &ws_stop,
                                            );
                                        },
                                    ));
                                });
                            if spawn_res.is_ok() {
                                return;
                            }
                            state.mark_closed();
                            break;
                        } else {
                            state.mark_closed();
                            break;
                        }
                    }
                    Err(err) => {
                        let metrics_on = vm
                            .host
                            .routers
                            .get(rid)
                            .is_some_and(|r| r.metrics_path.is_some());
                        if let Some(secs) = err.retry_after_secs() {
                            if metrics_on {
                                crate::native::metrics::record_http_rejected("overload");
                            }
                            let bytes = format_503_response_bytes(secs);
                            let _ = writer.write_all(&bytes);
                            let _ = writer.flush();
                        } else {
                            if metrics_on {
                                crate::native::metrics::record_http_rejected("handler_error");
                            }
                            write_error_response(&mut writer, 500, "Internal Server Error");
                        }
                        break;
                    }
                }
                if !keep_alive || vm.host.routers[rid].stop_flag.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(ReadHttpError::Closed) => break,
            Err(ReadHttpError::Timeout) => {
                if vm.host.routers.get(rid).is_some_and(|r| r.metrics_path.is_some()) {
                    crate::native::metrics::record_http_rejected("bad_request");
                }
                write_error_response(&mut writer, 408, "Request Timeout");
                break;
            }
            Err(ReadHttpError::TooLarge) => {
                write_error_response(&mut writer, 413, "Payload Too Large");
                break;
            }
            Err(ReadHttpError::Bad(msg)) => {
                write_error_response(&mut writer, 400, &msg);
                break;
            }
            Err(ReadHttpError::Io(_)) => break,
        }
    }
    let _ = writer.flush();
    let _ = writer.get_ref().shutdown(std::net::Shutdown::Write);
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
fn stream_connection_blocking(
    writer: &mut std::io::BufWriter<TcpStream>,
    status: i64,
    headers: &OrderedMap,
    set_cookies: &[Obj],
    stream: HttpStreamSpec,
    head_only: bool,
    stop_flag: &std::sync::atomic::AtomicBool,
) {
    use std::io::Write as _;
    if let Err(err) =
        write_http_chunked_response_head_with_cookies(writer, status, Some(headers), set_cookies)
    {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            write_error_response(writer, 500, "Internal Server Error");
        }
        stream.channel.close();
        return;
    }
    if writer.flush().is_err() || head_only {
        stream.channel.close();
        return;
    }

    let mut chunk_buf = Vec::with_capacity(256);
    let mut last_activity = std::time::Instant::now();
    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let item = match stream.channel.try_recv_stream() {
            crate::native::chan::ChanTryRecv::Item(obj) => Some(obj),
            crate::native::chan::ChanTryRecv::Closed => {
                let _ = writer.write_all(b"0\r\n\r\n");
                let _ = writer.flush();
                break;
            }
            crate::native::chan::ChanTryRecv::Empty => {
                let wait_ms = match stream.kind {
                    HttpStreamKind::Sse { keep_alive: Some(ka) } => {
                        let rem = ka.saturating_sub(last_activity.elapsed());
                        (rem.as_millis() as i64).clamp(1, 200)
                    }
                    _ => 200,
                };
                match stream.channel.recv_timeout(wait_ms) {
                    Some(obj) => Some(obj),
                    None => {
                        if stream.channel.is_closed() {
                            let _ = writer.write_all(b"0\r\n\r\n");
                            let _ = writer.flush();
                            break;
                        }
                        if let HttpStreamKind::Sse { keep_alive: Some(ka) } = stream.kind
                            && last_activity.elapsed() >= ka
                        {
                            chunk_buf.clear();
                            append_http_chunk(&mut chunk_buf, b": keep-alive\n\n");
                            if writer.write_all(&chunk_buf).is_err() || writer.flush().is_err() {
                                break;
                            }
                            last_activity = std::time::Instant::now();
                        }
                        continue;
                    }
                }
            }
        };
        if let Some(obj) = item
            && let Some(payload) = format_stream_item_payload(stream.kind, &obj)
            && !payload.is_empty()
        {
            chunk_buf.clear();
            append_http_chunk(&mut chunk_buf, &payload);
            if writer.write_all(&chunk_buf).is_err() || writer.flush().is_err() {
                break;
            }
            last_activity = std::time::Instant::now();
        }
    }
    stream.channel.close();
}

fn format_validation_error_response(violations: &[Obj]) -> Obj {
    let mut body = String::from(r#"{"error":"validation_failed","issues":["#);
    for (idx, v) in violations.iter().enumerate() {
        if idx > 0 {
            body.push(',');
        }
        if let Obj::Record(rec) = v {
            let path = match rec.get_obj(0) {
                Obj::Str(s) => s.as_str(),
                _ => "",
            };
            let code = match rec.get_obj(1) {
                Obj::Str(s) => s.as_str(),
                _ => "",
            };
            let msg = match rec.get_obj(2) {
                Obj::Str(s) => s.as_str(),
                _ => "",
            };
            body.push_str(&format!(
                r#"{{"path":"{}","code":"{}","message":"{}"}}"#,
                json_escape_str(path),
                json_escape_str(code),
                json_escape_str(msg),
            ));
        }
    }
    body.push_str("]}");
    make_response_obj(422, &body, Some("application/json; charset=utf-8"))
}

fn lookup_req_str_map<'a>(map_obj: &'a Obj, key: &str) -> Option<&'a str> {
    let Obj::Map(m) = map_obj else {
        return None;
    };
    let val = m.get_str(key)?;
    match val {
        MapVal::Obj(Obj::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn decode_http_query_params(
    plan: &crate::ir::HttpQueryPlan,
    req_obj: &Obj,
) -> Result<Obj, String> {
    let Obj::Record(rec) = req_obj else {
        return Err("Expected Request".to_string());
    };
    let query_map = rec.get_obj(4);
    let params_map = rec.get_obj(5);
    let mut out = StructData::new(plan.schema_id, plan.scalar_len, plan.obj_len);

    for f in &plan.fields {
        let raw_opt = lookup_req_str_map(params_map, &f.param_name)
            .or_else(|| lookup_req_str_map(query_map, &f.param_name));

        match raw_opt {
            Some(raw) => {
                if f.is_optional && raw.is_empty() && f.kind != 0 {
                    out.set_obj(f.slot as usize, Obj::Empty);
                    continue;
                }
                match f.kind {
                    0 => out.set_obj(f.slot as usize, Obj::str(raw)),
                    1 => {
                        let n = raw.trim().parse::<i64>().map_err(|_| {
                            format!("Parameter '{}' must be an integer", f.param_name)
                        })?;
                        if f.is_optional {
                            out.set_obj(f.slot as usize, Obj::boxed_int(n));
                        } else {
                            out.set_scalar(f.slot as usize, n as u64);
                        }
                    }
                    2 => {
                        let v = raw.trim().parse::<f64>().map_err(|_| {
                            format!("Parameter '{}' must be a number", f.param_name)
                        })?;
                        if !v.is_finite() {
                            return Err(format!("Parameter '{}' must be finite", f.param_name));
                        }
                        if f.is_optional {
                            out.set_obj(f.slot as usize, Obj::boxed_float(v.to_bits()));
                        } else {
                            out.set_scalar(f.slot as usize, v.to_bits());
                        }
                    }
                    3 => {
                        let b = match raw.trim().to_ascii_lowercase().as_str() {
                            "true" | "1" => true,
                            "false" | "0" => false,
                            _ => {
                                return Err(format!(
                                    "Parameter '{}' must be a boolean",
                                    f.param_name
                                ));
                            }
                        };
                        if f.is_optional {
                            out.set_obj(f.slot as usize, Obj::boxed_bool(b));
                        } else {
                            out.set_scalar(f.slot as usize, b as u64);
                        }
                    }
                    _ => return Err("Unsupported query field kind".to_string()),
                }
            }
            None => match &f.default_val {
                Some(crate::ir::HttpQueryDefault::Nil) => {
                    out.set_obj(f.slot as usize, Obj::Empty);
                }
                Some(crate::ir::HttpQueryDefault::Str(s)) => {
                    out.set_obj(f.slot as usize, Obj::str(s.clone()));
                }
                Some(crate::ir::HttpQueryDefault::Int(n)) => {
                    if f.is_optional {
                        out.set_obj(f.slot as usize, Obj::boxed_int(*n));
                    } else {
                        out.set_scalar(f.slot as usize, *n as u64);
                    }
                }
                Some(crate::ir::HttpQueryDefault::Float(v)) => {
                    if f.is_optional {
                        out.set_obj(f.slot as usize, Obj::boxed_float(v.to_bits()));
                    } else {
                        out.set_scalar(f.slot as usize, v.to_bits());
                    }
                }
                Some(crate::ir::HttpQueryDefault::Bool(b)) => {
                    if f.is_optional {
                        out.set_obj(f.slot as usize, Obj::boxed_bool(*b));
                    } else {
                        out.set_scalar(f.slot as usize, *b as u64);
                    }
                }
                None if f.is_optional => {
                    out.set_obj(f.slot as usize, Obj::Empty);
                }
                None => {
                    return Err(format!("Missing required parameter '{}'", f.param_name));
                }
            },
        }
    }

    Ok(Obj::Record(Arc::new(out)))
}

fn convert_auto_http_response(
    module: &Module,
    raw: ExecResult,
    auto_resp_kind: Option<u8>,
) -> Result<Obj, RuntimeError> {
    let Some(kind) = auto_resp_kind else {
        return match raw {
            ExecResult::Obj(o) => Ok(o),
            _ => Err(err_msg("HTTP handler must return an object")),
        };
    };
    match raw {
        ExecResult::Void => Ok(make_response_obj(204, "", None)),
        ExecResult::Scalar(bits) => {
            let body = match kind {
                2 => {
                    let f = f64::from_bits(bits);
                    if f.is_finite() {
                        f.to_string()
                    } else {
                        "null".to_string()
                    }
                }
                3 => {
                    if bits != 0 {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    }
                }
                4 => return Ok(make_response_obj(204, "", None)),
                _ => (bits as i64).to_string(),
            };
            Ok(make_response_obj(
                200,
                body,
                Some("application/json; charset=utf-8"),
            ))
        }
        ExecResult::Obj(obj) => {
            if let Obj::Record(rec) = &obj
                && rec.schema_id == SCHEMA_HTTP_RESPONSE
            {
                return Ok(obj);
            }
            if matches!(obj, Obj::Empty) {
                if kind == 5 {
                    return Ok(make_response_obj(
                        404,
                        r#"{"error":"not_found","message":"Not found"}"#,
                        Some("application/json; charset=utf-8"),
                    ));
                }
                return Ok(make_response_obj(204, "", None));
            }
            let status = if let Obj::Record(rec) = &obj {
                crate::native::find_schema(&module.struct_schemas, rec.schema_id)
                    .map(|s| {
                        s.http_status
                            .unwrap_or(if s.is_error { 500 } else { 200 })
                    })
                    .unwrap_or(200)
            } else {
                200
            };
            match crate::native::json_encode::encode_json_obj(&obj, &module.struct_schemas) {
                Ok(json_str) => Ok(make_response_obj(
                    status as i64,
                    json_str,
                    Some("application/json; charset=utf-8"),
                )),
                Err(e) => Ok(make_response_obj(
                    500,
                    format!(
                        r#"{{"error":"encode_error","message":"{}"}}"#,
                        json_escape_str(&e.message)
                    ),
                    Some("application/json; charset=utf-8"),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ip_conn_limiter_enforces_remote_and_loopback_caps_and_releases() {
        let limiter = IpConnLimiter::new(4);
        assert_eq!(limiter.max_remote_per_ip, 4);
        assert_eq!(limiter.max_loopback_per_ip, 32);

        let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut remote_permits = Vec::new();
        for _ in 0..limiter.max_remote_per_ip {
            remote_permits.push(limiter.try_acquire(remote).expect("remote within cap"));
        }
        assert!(limiter.try_acquire(remote).is_none(), "remote cap reached");

        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped());
        assert!(limiter.try_acquire(mapped).is_none(), "IPv4-mapped IPv6 shares limit");

        drop(remote_permits.pop());
        let _p_extra = limiter.try_acquire(remote).expect("slot freed after drop");
        drop(remote_permits);
        drop(_p_extra);

        // IPv6 clients are grouped by /64 prefix to prevent trivial suffix rotation bypasses.
        let v6_a = IpAddr::V6("2001:db8:abcd:1234::1".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2001:db8:abcd:1234:feed::9999".parse::<Ipv6Addr>().unwrap());
        let v6_other_prefix = IpAddr::V6("2001:db8:abcd:1235::1".parse::<Ipv6Addr>().unwrap());
        let mut v6_permits = Vec::new();
        for _ in 0..limiter.max_remote_per_ip {
            v6_permits.push(limiter.try_acquire(v6_a).expect("v6 /64 within cap"));
        }
        assert!(limiter.try_acquire(v6_b).is_none(), "same /64 shares cap");
        assert!(limiter.try_acquire(v6_other_prefix).is_some(), "different /64 has own bucket");
        drop(v6_permits);

        let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mut loop_permits = Vec::new();
        for _ in 0..limiter.max_loopback_per_ip {
            loop_permits.push(limiter.try_acquire(loopback).expect("loopback within cap"));
        }
        let v4_mapped_loopback = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(
            limiter.try_acquire(v4_mapped_loopback).is_some(),
            "separate loopback IPv4 has own bucket"
        );
        assert!(limiter.try_acquire(loopback).is_none(), "v6 loopback cap enforced");
        drop(loop_permits);
        assert!(limiter.try_acquire(loopback).is_some());

        // Trusted proxies bypass per-IP remote caps.
        let proxies = vec![
            IpNet::parse("172.17.0.0/16").unwrap(),
            IpNet::parse("fd00:1::/48").unwrap(),
            IpNet::parse("10.0.0.5").unwrap(),
        ];
        assert!(proxies[0].contains("172.17.42.9".parse().unwrap()));
        assert!(proxies[0].contains("::ffff:172.17.42.9".parse().unwrap()));
        assert!(!proxies[0].contains("172.18.0.1".parse().unwrap()));
        assert!(proxies[1].contains("fd00:1::beef".parse().unwrap()));
        assert!(proxies[2].contains("10.0.0.5".parse().unwrap()));

        let proxied_limiter = IpConnLimiter::with_config(4, 2, proxies);
        let proxy_ip: IpAddr = "172.17.0.10".parse().unwrap();
        let mut proxy_permits = Vec::new();
        for _ in 0..20 {
            proxy_permits.push(proxied_limiter.try_acquire(proxy_ip).expect("trusted proxy unrestricted"));
        }
        let untrusted_ip: IpAddr = "198.51.100.7".parse().unwrap();
        let _u1 = proxied_limiter.try_acquire(untrusted_ip).unwrap();
        let _u2 = proxied_limiter.try_acquire(untrusted_ip).unwrap();
        assert!(proxied_limiter.try_acquire(untrusted_ip).is_none());
    }

    #[test]
    fn http_server_config_precedence_env_over_router_over_default() {
        let default_cfg = HttpServerConfig::resolve_with_env(&RouterServerOptions::default(), |_| None);
        assert_eq!(default_cfg.idle_timeout, DEFAULT_IDLE_TIMEOUT);
        assert_eq!(default_cfg.header_timeout, DEFAULT_HEADER_TIMEOUT);
        assert_eq!(default_cfg.body_timeout, DEFAULT_BODY_TIMEOUT);
        assert_eq!(
            default_cfg.max_conns,
            (default_cfg.workers * 128).clamp(512, 8192)
        );
        assert_eq!(default_cfg.max_body, MAX_BODY);
        assert!(default_cfg.trusted_proxies.is_empty());

        let router_opts = RouterServerOptions {
            workers: Some(12),
            idle_timeout_ms: Some(1500),
            header_timeout_ms: Some(4000),
            body_timeout_ms: Some(12_000),
            max_conns_per_ip: Some(0),
            max_body_bytes: Some(2 * 1024 * 1024),
            trusted_proxies: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into()],
        };
        let router_cfg = HttpServerConfig::resolve_with_env(&router_opts, |_| None);
        assert_eq!(router_cfg.workers, 12);
        assert_eq!(router_cfg.idle_timeout, Duration::from_millis(1500));
        assert_eq!(router_cfg.header_timeout, Duration::from_millis(4000));
        assert_eq!(router_cfg.body_timeout, Duration::from_millis(12_000));
        assert_eq!(router_cfg.max_conns_per_ip, 0);
        assert_eq!(router_cfg.max_conns, 1536);
        assert_eq!(router_cfg.max_body, 2 * 1024 * 1024);
        assert_eq!(router_cfg.trusted_proxies.len(), 2);

        let env_cfg = HttpServerConfig::resolve_with_env(&router_opts, |k| match k {
            "CONDUIT_HTTP_WORKERS" => Some("24".into()),
            "CONDUIT_HTTP_IDLE_TIMEOUT_MS" => Some("7500".into()),
            "CONDUIT_HTTP_HEADER_TIMEOUT_MS" => Some("9000".into()),
            "CONDUIT_HTTP_BODY_TIMEOUT_MS" => Some("45000".into()),
            "CONDUIT_HTTP_MAX_CONNS_PER_IP" => Some("16".into()),
            "CONDUIT_HTTP_MAX_CONNS" => Some("2048".into()),
            "CONDUIT_HTTP_MAX_BODY" => Some("4194304".into()),
            "CONDUIT_HTTP_TRUSTED_PROXIES" => Some("".into()),
            _ => None,
        });
        assert_eq!(env_cfg.workers, 24);
        assert_eq!(env_cfg.idle_timeout, Duration::from_millis(7500));
        assert_eq!(env_cfg.header_timeout, Duration::from_millis(9000));
        assert_eq!(env_cfg.body_timeout, Duration::from_millis(45_000));
        assert_eq!(env_cfg.max_conns_per_ip, 16);
        assert_eq!(env_cfg.max_conns, 2048);
        assert_eq!(env_cfg.max_body, 4 * 1024 * 1024);
        assert!(env_cfg.trusted_proxies.is_empty());

        let clamped_low = HttpServerConfig::resolve_with_env(&router_opts, |k| match k {
            "CONDUIT_HTTP_MAX_BODY" => Some("64".into()),
            _ => None,
        });
        assert_eq!(clamped_low.max_body, MIN_CONFIG_BODY);

        let clamped_high = HttpServerConfig::resolve_with_env(&router_opts, |k| match k {
            "CONDUIT_HTTP_MAX_BODY" => Some("999999999".into()),
            _ => None,
        });
        assert_eq!(clamped_high.max_body, MAX_CONFIG_BODY);
    }

    #[test]
    fn http_max_body_limit_loopback_e2e() {
        use std::io::{Read, Write};

        let src = r#"
            import * as http from "cdt.http"

            export func setup_router() -> http.Router {
                r := http.router()
                r.workers(1)
                r.max_body(1024)
                r.post("/echo", (req: http.Request) -> http.Response => {
                    return http.text(req.body)
                })
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile max_body test router");
        let setup_fid = module.func_id("setup_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);

        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let ok_body = "x".repeat(64);
        let mut s_ok = TcpStream::connect(addr).unwrap();
        s_ok.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            s_ok,
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        )
        .unwrap();
        let mut resp_ok = String::new();
        s_ok.read_to_string(&mut resp_ok).unwrap();
        assert!(
            resp_ok.starts_with("HTTP/1.1 200 OK") && resp_ok.ends_with(&format!("\r\n\r\n{ok_body}")),
            "expected 200 with echoed body, got: {resp_ok}"
        );

        let too_big = "y".repeat(2048);
        let mut s_big = TcpStream::connect(addr).unwrap();
        s_big.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = write!(
            s_big,
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            too_big.len(),
            too_big
        );
        let mut resp_big = String::new();
        let _ = s_big.read_to_string(&mut resp_big);
        assert!(
            resp_big.starts_with("HTTP/1.1 413 "),
            "expected 413 Payload Too Large, got: {resp_big}"
        );

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }

    #[test]
    fn http_keepalive_pipelining_and_header_timeout_loopback_e2e() {
        use std::io::{BufRead, BufReader, Read, Write};

        let src = r#"
            import * as http from "cdt.http"

            export func setup_router() -> http.Router {
                r := http.router()
                r.workers(2)
                r.timeouts(1500, 1000, 1000)
                r.get("/hello", (_req: http.Request) -> http.Response => {
                    return http.text("hi")
                })
                r.post("/echo", (req: http.Request) -> http.Response => {
                    return http.text(req.body)
                })
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile HTTP test router");
        let setup_fid = module.func_id("setup_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);

        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        // The reactor can hold more stalled sockets than workers. The blocking
        // backend needs one worker free to handle the other requests.
        let stalled_connections = if cfg!(any(
            target_os = "macos",
            target_os = "ios",
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
        )) {
            8
        } else {
            1
        };
        let mut slow_conns = Vec::new();
        for _ in 0..stalled_connections {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
            slow_conns.push(s);
        }

        // A normal connection can serve repeated requests while the slow sockets are open.
        {
            let fast = TcpStream::connect(addr).unwrap();
            fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut fast = BufReader::new(fast);
            for _ in 0..2 {
                fast.get_mut()
                    .write_all(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .unwrap();
                let mut line = String::new();
                fast.read_line(&mut line).unwrap();
                assert_eq!(line, "HTTP/1.1 200 OK\r\n");
                loop {
                    line.clear();
                    assert_ne!(fast.read_line(&mut line).unwrap(), 0, "incomplete response headers");
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = [0u8; 2];
                fast.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"hi");
            }

            // Two pipelined requests arrive back in order.
            fast.get_mut().write_all(
                b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping",
            )
            .unwrap();
            let mut all = Vec::new();
            fast.read_to_end(&mut all).unwrap();
            let combined = String::from_utf8_lossy(&all);
            assert!(combined.contains("\r\n\r\nhiHTTP/1.1 200 OK"), "pipelined resp 1: {combined}");
            assert!(combined.ends_with("\r\n\r\nping"), "pipelined resp 2: {combined}");
        }

        // A POST body can span multiple writes.
        {
            let mut split = TcpStream::connect(addr).unwrap();
            split.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            split
                .write_all(
                    b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 6\r\nConnection: close\r\n\r\nab",
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(30));
            split.write_all(b"cdef").unwrap();
            let mut all = String::new();
            split.read_to_string(&mut all).unwrap();
            assert!(all.contains("200 OK") && all.ends_with("\r\n\r\nabcdef"), "split body: {all}");
        }

        // An incomplete request receives 408 when its header deadline expires.
        slow_conns[0]
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut timeout_resp = String::new();
        slow_conns[0].read_to_string(&mut timeout_resp).unwrap();
        assert!(
            timeout_resp.starts_with("HTTP/1.1 408 Request Timeout"),
            "expected 408 timeout, got: {timeout_resp}"
        );
        drop(slow_conns);

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }

    #[test]
    fn http_static_binary_streaming_and_head_loopback_e2e() {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        let tmp = std::env::temp_dir().join(format!("conduit_static_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut png_bytes: Vec<u8> = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\xfd\x80".to_vec();
        let target_len = 140 * 1024;
        png_bytes.reserve(target_len);
        for i in 0..(target_len - png_bytes.len()) {
            png_bytes.push(((i * 73 + 0xA5) & 0xFF) as u8);
        }
        assert!(std::str::from_utf8(&png_bytes).is_err());

        let font_bytes: Vec<u8> = vec![b'w', b'O', b'F', b'2', 0x00, 0xFF, 0xFE, 0x81, 0x99, 0x00];
        std::fs::write(tmp.join("logo.png"), &png_bytes).unwrap();
        std::fs::write(tmp.join("font.woff2"), &font_bytes).unwrap();
        std::fs::write(tmp.join("blocked.png"), b"\x89PNGblocked").unwrap();

        let dir_str = tmp.to_string_lossy().replace('\\', "/");
        let src = format!(
            r#"
            import * as http from "cdt.http"

            func tag_static(req: http.Request, resp: http.Response) -> http.Response {{
                if req.path == "/assets/blocked.png" {{
                    return http.response(403, "Forbidden")
                }}
                hdrs := resp.headers
                hdrs.set("x-static-hook", "yes")
                return http.response_with(resp.status, resp.body, hdrs)
            }}

            router StaticApi {{
                cors "*"
                static "/assets" => "{dir_str}"
                after tag_static
            }}

            export func setup_static_router() -> http.Router {{
                r := http.build<StaticApi>()
                r.workers(2)
                return r
            }}
        "#
        );

        let module = crate::frontend::compile_source(&src).expect("compile static router");
        let setup_fid = module.func_id("setup_static_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);

        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        // 1 & 2. Keep-alive HEAD followed by >128 KiB binary GET on the same socket.
        {
            let mut conn = TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(b"HEAD /assets/logo.png HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .unwrap();

            let mut head_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            let head_end = loop {
                let n = conn.read(&mut chunk).unwrap();
                assert!(n > 0, "unexpected EOF waiting for HEAD headers");
                head_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = crate::native::http::find_crlf_crlf(&head_buf) {
                    break pos;
                }
            };
            assert_eq!(
                head_buf.len(),
                head_end,
                "HEAD response must not include body bytes"
            );
            let head_lower = String::from_utf8_lossy(&head_buf[..head_end]).to_ascii_lowercase();
            assert!(head_lower.starts_with("http/1.1 200 ok\r\n"), "{head_lower}");
            assert!(head_lower.contains("content-type: image/png\r\n"), "{head_lower}");
            assert!(
                head_lower.contains(&format!("content-length: {}\r\n", png_bytes.len())),
                "{head_lower}"
            );
            assert!(head_lower.contains("x-static-hook: yes\r\n"), "{head_lower}");
            assert!(
                head_lower.contains("access-control-allow-origin: *\r\n"),
                "{head_lower}"
            );

            conn.write_all(
                b"GET /assets/logo.png HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut raw_get = Vec::new();
            conn.read_to_end(&mut raw_get).unwrap();
            let split = crate::native::http::find_crlf_crlf(&raw_get).unwrap();
            let get_head_lower = String::from_utf8_lossy(&raw_get[..split]).to_ascii_lowercase();
            assert!(get_head_lower.starts_with("http/1.1 200 ok\r\n"), "{get_head_lower}");
            assert!(
                get_head_lower.contains(&format!("content-length: {}\r\n", png_bytes.len())),
                "{get_head_lower}"
            );
            assert!(get_head_lower.contains("x-static-hook: yes\r\n"), "{get_head_lower}");
            assert!(
                get_head_lower.contains("access-control-allow-origin: *\r\n"),
                "{get_head_lower}"
            );
            assert_eq!(&raw_get[split..], png_bytes.as_slice());
        }

        // 3. Binary woff2 font file preserves MIME type and exact bytes.
        {
            let mut conn = TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(
                b"GET /assets/font.woff2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut raw = Vec::new();
            conn.read_to_end(&mut raw).unwrap();
            let split = crate::native::http::find_crlf_crlf(&raw).unwrap();
            let head_lower = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
            assert!(head_lower.starts_with("http/1.1 200 ok\r\n"), "{head_lower}");
            assert!(head_lower.contains("content-type: font/woff2\r\n"), "{head_lower}");
            assert_eq!(&raw[split..], font_bytes.as_slice());
        }

        // 4. `after` hook can override static response status/body cleanly.
        {
            let mut conn = TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(
                b"GET /assets/blocked.png HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut raw = Vec::new();
            conn.read_to_end(&mut raw).unwrap();
            let text = String::from_utf8(raw).unwrap();
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
            assert!(text.ends_with("\r\n\r\nForbidden"), "{text}");
        }

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn http_static_dir_respects_deny_read_subdirectory() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!(
            "conduit_static_perm_{}_{}",
            std::process::id(),
            nanos
        ));
        let secret_dir = tmp.join("secret");
        std::fs::create_dir_all(&secret_dir).unwrap();
        std::fs::write(tmp.join("ok.txt"), b"public").unwrap();
        std::fs::write(secret_dir.join("key.txt"), b"hidden").unwrap();

        let src = format!(
            r#"
            import * as http from "cdt.http"
            router StaticApi {{
                static "/assets" => "{root}"
            }}
            export func setup() -> http.Router {{
                return http.build<StaticApi>()
            }}
            "#,
            root = tmp.to_string_lossy().replace('\\', "/"),
        );
        let module = crate::frontend::compile_source(&src).unwrap();
        let setup_fid = module.func_id("setup").unwrap();

        // Registering static_dir without read permission must fail.
        let mut denied_vm = Vm::with_permissions(Permissions::deny_all());
        let err = denied_vm.call(&module, setup_fid, &[], &[]).unwrap_err();
        assert!(err.message.contains("Permission denied:"), "{}", err.message);

        // Registering with --allow-read=<tmp> --deny-read=<tmp>/secret allows ok.txt but blocks secret/key.txt.
        let mut b = Permissions::builder();
        assert!(b.apply_flag(&format!("--allow-read={}", tmp.display())).unwrap());
        assert!(
            b.apply_flag(&format!("--deny-read={}", secret_dir.display()))
                .unwrap()
        );
        let mut vm = Vm::with_permissions(b.build());
        let Obj::Record(sd) = vm.call_obj(&module, setup_fid, &[], &[]).unwrap() else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;

        let req_ok = crate::native::http::read_http_request(
            &mut b"GET /assets/ok.txt HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        )
        .unwrap()
        .into_request_obj();
        match vm
            .dispatch_router_request_inner(&module, 0, 0, rid, req_ok, false)
            .unwrap()
        {
            DispatchedHttpResponse::Obj(resp) => {
                let (status, body, _) = vm.extract_response_fields(&resp).unwrap();
                assert_eq!(status, 200);
                assert_eq!(body, "public");
            }
            DispatchedHttpResponse::StaticFile { .. }
            | DispatchedHttpResponse::CompressedObj { .. }
            | DispatchedHttpResponse::Stream { .. }
            | DispatchedHttpResponse::WsUpgrade { .. } => panic!("unexpected StaticFile"),
        }

        let req_secret = crate::native::http::read_http_request(
            &mut b"GET /assets/secret/key.txt HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        )
        .unwrap()
        .into_request_obj();
        match vm
            .dispatch_router_request_inner(&module, 0, 0, rid, req_secret, false)
            .unwrap()
        {
            DispatchedHttpResponse::Obj(resp) => {
                let (status, _, _) = vm.extract_response_fields(&resp).unwrap();
                assert_eq!(status, 404);
            }
            DispatchedHttpResponse::StaticFile { .. }
            | DispatchedHttpResponse::CompressedObj { .. }
            | DispatchedHttpResponse::Stream { .. }
            | DispatchedHttpResponse::WsUpgrade { .. } => panic!("denied subdirectory was served"),
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn http_redirect_permission_denied_loopback_e2e() {
        use std::io::Write;

        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = l1.local_addr().unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = l2.local_addr().unwrap();
        l2.set_nonblocking(true).unwrap();

        let h1 = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l1.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 512];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    addr2.port()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        let src = format!(
            r#"
            import * as http from "cdt.http"
            export func fetch() -> String | http.HttpError {{
                r := http.get("http://127.0.0.1:{p1}/start")?
                return r.body
            }}
            "#,
            p1 = addr1.port(),
        );
        let module = crate::frontend::compile_source(&src).unwrap();
        let fid = module.func_id("fetch").unwrap();

        let mut b = Permissions::builder();
        assert!(
            b.apply_flag(&format!("--allow-net=127.0.0.1:{}", addr1.port()))
                .unwrap()
        );
        let mut vm = Vm::with_permissions(b.build());
        let err = vm.call(&module, fid, &[], &[]).unwrap_err();
        assert!(
            err.message
                .contains(&format!("127.0.0.1:{}", addr2.port())),
            "expected redirect target port in error, got: {}",
            err.message
        );
        assert!(
            err.message.starts_with("Permission denied:"),
            "{}",
            err.message
        );

        assert!(
            l2.accept().is_err(),
            "redirect target should never receive a connection"
        );
        h1.join().unwrap();
    }

    #[test]
    fn http_password_hash_overload_returns_503_without_starving_health() {
        use crate::native::crypto::{PasswordHashGate, hash_password};
        use std::io::{Read, Write};

        let Obj::Str(stored_hash) = hash_password("s3cr3t!") else {
            panic!("expected password hash string");
        };

        let src = r#"
            import * as http from "cdt.http"
            import * as crypto from "cdt.crypto"

            export func setup_auth_router(stored_hash: String) -> http.Router {
                r := http.router()
                r.workers(2)
                r.get("/health", (_req: http.Request) -> http.Response => {
                    return http.text("ok")
                })
                r.post("/login", (req: http.Request) -> http.Response => {
                    switch crypto.verify_password(req.body, stored_hash) {
                        case Bool(ok):
                            if ok {
                                return http.text("logged-in")
                            }
                            return http.response(401, "unauthorized")
                        case crypto.CryptoError(e):
                            if e.kind == "overloaded" {
                                hdrs := Map<String, String>()
                                hdrs.set("retry-after", "1")
                                return http.response_with(503, e.message, hdrs)
                            }
                            return http.response(500, e.message)
                    }
                })
                r.post("/register", (req: http.Request) -> http.Response => {
                    switch crypto.hash_password(req.body) {
                        case String(h):
                            return http.text(h)
                        case crypto.CryptoError(e):
                            if e.kind == "overloaded" {
                                hdrs := Map<String, String>()
                                hdrs.set("retry-after", "1")
                                return http.response_with(503, e.message, hdrs)
                            }
                            return http.response(500, e.message)
                    }
                })
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile auth overload router");
        let setup_fid = module.func_id("setup_auth_router").unwrap();
        let mut init_vm = Vm::new();
        let gate = Arc::new(PasswordHashGate::new(1, 0, Duration::from_millis(20)));
        init_vm.set_password_hash_gate(Arc::clone(&gate));

        let router_obj = init_vm
            .call_obj(&module, setup_fid, &[], &[Obj::Str(stored_hash)])
            .unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);
        let gate_for_srv = Arc::clone(&gate);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);

        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                Some(gate_for_srv),
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let send_raw = |raw_req: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // Hold the single password-hashing permit to simulate CPU saturation.
        let held = gate.try_acquire().unwrap();

        // Unrelated endpoints stay responsive with 200 OK while /login and /register shed with 503.
        let health = send_raw("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(
            health.starts_with("HTTP/1.1 200 OK\r\n") && health.ends_with("\r\n\r\nok"),
            "{health}"
        );

        let login_503 = send_raw(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\nConnection: close\r\n\r\ns3cr3t!",
        );
        let login_503_lower = login_503.to_ascii_lowercase();
        assert!(
            login_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{login_503}"
        );
        assert!(
            login_503_lower.contains("\r\nretry-after: 1\r\n"),
            "{login_503}"
        );

        let reg_503 = send_raw(
            "POST /register HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\nConnection: close\r\n\r\ns3cr3t!",
        );
        assert!(
            reg_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{reg_503}"
        );

        // Once capacity frees up, /login verifies normally.
        drop(held);
        let login_ok = send_raw(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\nConnection: close\r\n\r\ns3cr3t!",
        );
        assert!(
            login_ok.starts_with("HTTP/1.1 200 OK\r\n") && login_ok.ends_with("\r\n\r\nlogged-in"),
            "{login_ok}"
        );

        let login_bad = send_raw(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nwrong",
        );
        assert!(
            login_bad.starts_with("HTTP/1.1 401 "),
            "{login_bad}"
        );

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }

    #[test]
    fn http_cookies_forms_and_multipart_loopback_e2e() {
        use std::io::{Read, Write};

        let src = r#"
            import * as http from "cdt.http"

            func read_form(req: http.Request) -> String | http.HttpError {
                single := req.form()?
                all := req.form_all()?
                tags_len := (all.get("tag") ?? [String]()).len()
                s_name := single.get("name") ?? ""
                s_msg := single.get("msg") ?? ""
                return "{s_name}|{tags_len}|{s_msg}"
            }

            export func setup_router() -> http.Router {
                r := http.router()
                r.get("/set-cookies", (req: http.Request) -> http.Response => {
                    sid := req.cookie("sid") ?? "none"
                    prefs := req.cookies().get("prefs") ?? "none"
                    c1 := http.cookie("session", "{sid}_{prefs}").path("/").max_age(600).http_only(true)
                    c2 := http.cookie("theme", "dark").path("/ui").secure(true).same_site("None")
                    var resp = http.text("{sid}:{prefs}")
                    switch resp.set_cookie(c1) {
                        case http.Response(r1): resp = r1
                        case http.HttpError(_e): return http.response(500, "c1")
                    }
                    switch resp.set_cookie(c2) {
                        case http.Response(r2): resp = r2
                        case http.HttpError(_e): return http.response(500, "c2")
                    }
                    switch resp.clear_cookie("legacy", "/old") {
                        case http.Response(r3): resp = r3
                        case http.HttpError(_e): return http.response(500, "c3")
                    }
                    return resp
                })
                r.post("/form", (req: http.Request) -> http.Response => {
                    switch read_form(req) {
                        case String(ok):
                            return http.text(ok)
                        case http.HttpError(e):
                            return http.response(400, "{e.kind}:{e.message}")
                    }
                })
                r.post("/upload", (req: http.Request) -> http.Response => {
                    switch req.multipart(512, 4) {
                        case http.MultipartForm(form):
                            title := form.fields.get("title") ?? ""
                            tags_len := form.fields_all("tag").len()
                            switch form.files[0] {
                                case http.UploadedFile(f):
                                    return http.text("{title}|{tags_len}|{f.name}|{f.filename}|{f.content_type}|{f.size}")
                                case IndexError(_e):
                                    return http.response(400, "missing_file")
                            }
                        case http.HttpError(e):
                            if e.kind == "payload_too_large" {
                                return http.response(413, e.kind)
                            }
                            return http.response(400, e.kind)
                    }
                })
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile loopback cookie/form router");
        let setup_fid = module.func_id("setup_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);

        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let send_bytes = |raw_req: &[u8]| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw_req).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // 1. Multiple incoming Cookie headers + multiple Set-Cookie headers emitted on wire
        let raw_cookie_req = concat!(
            "GET /set-cookies HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Cookie: sid=u42\r\n",
            "Cookie: prefs=compact\r\n",
            "Connection: close\r\n\r\n"
        );
        let cookie_resp = send_bytes(raw_cookie_req.as_bytes());
        assert!(cookie_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{cookie_resp}");
        assert!(cookie_resp.ends_with("\r\n\r\nu42:compact"), "{cookie_resp}");
        assert_eq!(cookie_resp.matches("\r\nSet-Cookie: ").count(), 3, "{cookie_resp}");
        assert!(
            cookie_resp.contains("Set-Cookie: session=u42_compact; Path=/; Max-Age=600; HttpOnly; SameSite=Lax\r\n"),
            "{cookie_resp}"
        );
        assert!(
            cookie_resp.contains("Set-Cookie: theme=dark; Path=/ui; Secure; HttpOnly; SameSite=None\r\n"),
            "{cookie_resp}"
        );
        assert!(
            cookie_resp.contains("Set-Cookie: legacy=; Path=/old; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT;"),
            "{cookie_resp}"
        );

        // 2. HTTP client Response.cookies() & Response.cookie() parse all Set-Cookie headers
        let client_url = format!("http://{}/set-cookies", addr);
        let client_hdrs = vec![("Cookie".to_string(), "sid=u9; prefs=wide".to_string())];
        let client_resp = crate::native::http::http_client_request(
            "GET",
            &client_url,
            "",
            &client_hdrs,
        );
        let Obj::Record(client_rec) = &client_resp else {
            panic!("expected client Response");
        };
        assert!(matches!(
            crate::native::http_forms::lookup_response_cookie(client_rec.as_ref(), "session"),
            Obj::Str(s) if s.as_str() == "u9_wide"
        ));
        assert!(matches!(
            crate::native::http_forms::lookup_response_cookie(client_rec.as_ref(), "theme"),
            Obj::Str(s) if s.as_str() == "dark"
        ));

        // 3. application/x-www-form-urlencoded + Content-Type validation
        let form_body = "name=Bob+Lee&tag=a&tag=b&msg=%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82";
        let form_req = format!(
            "POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form_body.len(),
            form_body
        );
        let form_resp = send_bytes(form_req.as_bytes());
        assert!(form_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{form_resp}");
        assert!(form_resp.ends_with("\r\n\r\nBob Lee|2|привет"), "{form_resp}");

        let bad_form_req = "POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let bad_form_resp = send_bytes(bad_form_req.as_bytes());
        assert!(
            bad_form_resp.starts_with("HTTP/1.1 400 ") && bad_form_resp.contains("invalid_content_type"),
            "{bad_form_resp}"
        );

        // 4. multipart/form-data binary PNG bytes + filename sanitization + limit enforcement
        let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02";
        let mut mp_body = Vec::new();
        mp_body.extend_from_slice(b"--BND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nAvatar\r\n");
        mp_body.extend_from_slice(b"--BND\r\nContent-Disposition: form-data; name=\"tag\"\r\n\r\nx\r\n");
        mp_body.extend_from_slice(b"--BND\r\nContent-Disposition: form-data; name=\"tag\"\r\n\r\ny\r\n");
        mp_body.extend_from_slice(b"--BND\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"../../etc/evil.png\"\r\nContent-Type: image/png\r\n\r\n");
        mp_body.extend_from_slice(png_bytes);
        mp_body.extend_from_slice(b"\r\n--BND--\r\n");

        let mut mp_req = format!(
            "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary=BND\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            mp_body.len()
        )
        .into_bytes();
        mp_req.extend_from_slice(&mp_body);
        let mp_resp = send_bytes(&mp_req);
        assert!(mp_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{mp_resp}");
        assert!(mp_resp.ends_with("\r\n\r\nAvatar|2|avatar|evil.png|image/png|11"), "{mp_resp}");

        // Exceeds max_bytes (512) -> 413 payload_too_large
        let big_body = vec![b'a'; 600];
        let mut big_req = format!(
            "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary=BND\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            big_body.len()
        )
        .into_bytes();
        big_req.extend_from_slice(&big_body);
        let big_resp = send_bytes(&big_req);
        assert!(
            big_resp.starts_with("HTTP/1.1 413 ") && big_resp.ends_with("\r\n\r\npayload_too_large"),
            "{big_resp}"
        );

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }

    #[ignore]
    #[test]
    fn bench_hot_paths_v037() {
        use std::hint::black_box;
        use std::time::Instant;

        fn median_ms<F: FnMut()>(mut f: F) -> f64 {
            f(); // warmup
            let mut runs = Vec::with_capacity(5);
            for _ in 0..5 {
                let t0 = Instant::now();
                f();
                runs.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            runs.sort_by(|a, b| a.total_cmp(b));
            runs[2]
        }

        // W1: 50,000 iterations of validation.check with @validation.regex
        let w1_src = r#"
            import * as validation from "cdt.validation"
            struct Signup { slug: String @validation.regex("^[a-z0-9-]{3,16}$") }
            export func bench_val() -> Int {
                var ok = 0
                var i = 0
                s := Signup(slug: "user-01")
                while i < 50000 {
                    switch validation.check(s) {
                        case Signup(_): ok = ok + 1
                        case validation.ValidationError(_):
                    }
                    i = i + 1
                }
                return ok
            }
        "#;
        let w1_mod = crate::frontend::compile_source(w1_src).unwrap();
        let w1_fid = w1_mod.func_id("bench_val").unwrap();
        let mut w1_vm = Vm::new();
        let w1_ms = median_ms(|| {
            let res = w1_vm.call(&w1_mod, w1_fid, &[], &[]).unwrap();
            assert_eq!(res, ExecResult::Scalar(50_000));
        });

        // W2: 500 scans over ~32 KiB log buffer (start-anchored fail, literal prefix, find_all)
        let mut log_buf = String::with_capacity(34 * 1024);
        for i in 0..512usize {
            if i == 500 {
                log_buf.push_str("2026-12-03T12:00:00Z ERROR [code=42] request timed out at worker\n");
            } else {
                log_buf.push_str("2026-12-03T12:00:00Z INFO handled GET /api/v1/items in 12 ms\n");
            }
        }
        let re_anch = crate::native::regex::compile_regex(r"^WARN: (\d+)").unwrap();
        let re_pref = crate::native::regex::compile_regex(r"ERROR \[code=(\d+)\]").unwrap();
        let re_nums = crate::native::regex::compile_regex(r"\d{2,4}").unwrap();
        let w2_ms = median_ms(|| {
            let mut acc = 0usize;
            for _ in 0..500 {
                if re_anch.is_match(&log_buf) {
                    acc += 1;
                }
                if let Some((s, e)) = re_pref.find(&log_buf) {
                    acc += e - s;
                }
                acc += re_nums.find_all(&log_buf).len();
            }
            black_box(acc);
        });

        // W3: 50,000 incoming RawHttpRequest::into_request_obj + Router dispatch reading header/cookie/query
        let w3_src = r#"
            import * as http from "cdt.http"
            export func setup_bench() -> http.Router {
                r := http.router()
                r.get("/api/items", (req: http.Request) -> http.Response => {
                    _auth := req.header("authorization") ?? ""
                    _sid := req.cookie("sid") ?? ""
                    _page := req.query_param("page") ?? ""
                    return http.ok_json(_page)
                })
                return r
            }
        "#;
        let w3_mod = crate::frontend::compile_source(w3_src).unwrap();
        let w3_fid = w3_mod.func_id("setup_bench").unwrap();
        let mut w3_vm = Vm::new();
        let Obj::Record(r_rec) = w3_vm.call_obj(&w3_mod, w3_fid, &[], &[]).unwrap() else {
            panic!("expected Router");
        };
        let w3_rid = r_rec.get_scalar(0) as usize;
        let raw_hdrs = vec![
            (header_key("host"), b"api.example.com".to_vec()),
            (header_key("user-agent"), b"conduit-bench/1.0".to_vec()),
            (header_key("accept"), b"application/json".to_vec()),
            (header_key("authorization"), b"Bearer tok_123456".to_vec()),
            (header_key("cookie"), b"sid=s9988; prefs=dark".to_vec()),
            (header_key("x-request-id"), b"req-123".to_vec()),
            (header_key("x-forwarded-for"), b"10.0.0.5".to_vec()),
            (header_key("connection"), b"keep-alive".to_vec()),
        ];
        let get_m = Arc::new(VmString::from("GET"));
        let w3_ms = median_ms(|| {
            let mut acc = 0usize;
            for _ in 0..50_000 {
                let raw = crate::native::http::RawHttpRequest {
                    method: Arc::clone(&get_m),
                    path: "/api/items".to_string(),
                    query: "page=2&limit=20".to_string(),
                    headers: raw_hdrs.clone(),
                    body: Vec::new(),
                    keep_alive: true,
                };
                let req_obj = raw.into_request_obj();
                let Ok(DispatchedHttpResponse::Obj(resp)) =
                    w3_vm.dispatch_router_request_inner(&w3_mod, 0, 0, w3_rid, req_obj, false)
                else {
                    panic!("dispatch failed");
                };
                if let Ok((st, _, _)) = w3_vm.extract_response_fields(&resp) {
                    acc += st as usize;
                }
            }
            black_box(acc);
        });

        // W4: 50,000 http.ok_json response build + HTTP/1.1 wire header serialization
        let payload = Obj::str(r#"{"ok":true,"id":42}"#);
        let w4_ms = median_ms(|| {
            let mut out = Vec::with_capacity(256);
            let mut bytes = 0usize;
            for _ in 0..50_000 {
                let resp = make_response_with_body_obj(
                    200,
                    payload.clone(),
                    Some("application/json; charset=utf-8"),
                );
                let (st, body, hdrs) = w3_vm.extract_response_fields(&resp).unwrap();
                let cookies = w3_vm.extract_response_set_cookies(&resp);
                out.clear();
                write_http_response_ext_with_cookies(
                    &mut out, st, body, hdrs, cookies, true, false,
                )
                .unwrap();
                bytes += out.len();
            }
            black_box(bytes);
        });

        println!(
            "BENCH_V037 W1_val_regex_ms={w1_ms:.2} W2_regex_scan_ms={w2_ms:.2} W3_http_req_ms={w3_ms:.2} W4_http_wire_ms={w4_ms:.2}"
        );
    }

    #[test]
    fn http_rate_limit_static_etag_range_and_compress_loopback_e2e() {
        use std::io::{BufRead, BufReader, Read, Write};

        let tmp = std::env::temp_dir().join(format!("cdt_http_038_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("sample.txt"), b"0123456789ABCDEF").unwrap();
        let static_dir = tmp.to_string_lossy().replace('\\', "\\\\");
        let big_payload = "conduit compression payload line; ".repeat(20);

        let src = format!(
            r#"
            import * as http from "cdt.http"

            func limited_ok(_req: http.Request) -> http.Response {{
                return http.text("ok")
            }}

            func big_text(_req: http.Request) -> http.Response {{
                return http.text("{big_payload}")
            }}

            func small_text(_req: http.Request) -> http.Response {{
                return http.text("tiny")
            }}

            router Api "V038" {{
                cors "*"
                compress true
                static "/assets" => "{static_dir}"
                rate_limit 20 / 60s

                get "/big" => big_text
                get "/small" => small_text

                group "/limited" {{
                    rate_limit 2 / 60s
                    get "/ok" => limited_ok
                }}
            }}

            export func setup_router() -> http.Router {{
                r := http.build<Api>()
                r.workers(2)
                r.trusted_proxies(["127.0.0.1"])
                return r
            }}

            export func client_get_big(url: String) -> String | http.HttpError {{
                r := http.get(url)?
                ce := r.headers.get("content-encoding") ?? "none"
                n := r.body.len()
                return "{{r.status}}:{{ce}}:{{n}}"
            }}
            "#
        );

        let module = crate::frontend::compile_source(&src).expect("compile 0.3.8 loopback e2e");
        let setup_fid = module.func_id("setup_router").unwrap();
        let client_fid = module.func_id("client_get_big").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_mod = Arc::clone(&shared_mod);
        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                srv_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        fn send_raw(
            addr: std::net::SocketAddr,
            raw_req: &str,
            is_head: bool,
        ) -> (String, std::collections::HashMap<String, String>, Vec<u8>) {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut reader = BufReader::new(s);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).unwrap();
            let mut hdrs = std::collections::HashMap::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let vv = v.trim().to_string();
                    if kl == "content-length" {
                        content_len = vv.parse().unwrap_or(0);
                    }
                    hdrs.insert(kl, vv);
                }
            }
            let mut body = vec![0u8; if is_head { 0 } else { content_len }];
            if !is_head && content_len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            (status_line, hdrs, body)
        }

        // 1. Rate limiting with trusted proxy + X-Forwarded-For + CORS preserved on 429
        let r1_req = "GET /limited/ok HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.50\r\nConnection: close\r\n\r\n";
        let (st1, h1, _) = send_raw(addr, r1_req, false);
        assert!(st1.starts_with("HTTP/1.1 200"), "{st1}");
        assert_eq!(h1.get("x-ratelimit-limit").map(String::as_str), Some("2"));
        assert_eq!(h1.get("x-ratelimit-remaining").map(String::as_str), Some("1"));

        let (st2, h2, _) = send_raw(addr, r1_req, false);
        assert!(st2.starts_with("HTTP/1.1 200"), "{st2}");
        assert_eq!(h2.get("x-ratelimit-remaining").map(String::as_str), Some("0"));

        let (st3, h3, _) = send_raw(addr, r1_req, false);
        assert!(st3.starts_with("HTTP/1.1 429"), "{st3}");
        assert!(h3.contains_key("retry-after"));
        assert_eq!(h3.get("x-ratelimit-remaining").map(String::as_str), Some("0"));
        assert_eq!(h3.get("access-control-allow-origin").map(String::as_str), Some("*"));

        // Distinct XFF client gets its own quota
        let other_req = "GET /limited/ok HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.51\r\nConnection: close\r\n\r\n";
        let (st_other, _, _) = send_raw(addr, other_req, false);
        assert!(st_other.starts_with("HTTP/1.1 200"), "{st_other}");

        // 2. Static file ETag, Last-Modified, 304, Range/206, and 416
        let (st_full, h_full, b_full) = send_raw(
            addr,
            "GET /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_full.starts_with("HTTP/1.1 200"), "{st_full}");
        assert_eq!(&b_full, b"0123456789ABCDEF");
        assert_eq!(h_full.get("accept-ranges").map(String::as_str), Some("bytes"));
        let etag = h_full.get("etag").unwrap().clone();
        let last_mod = h_full.get("last-modified").unwrap().clone();

        let (st_304_etag, _, b_304) = send_raw(
            addr,
            &format!("GET /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"),
            false,
        );
        assert!(st_304_etag.starts_with("HTTP/1.1 304"), "{st_304_etag}");
        assert!(b_304.is_empty());

        let (st_304_ims, _, _) = send_raw(
            addr,
            &format!("GET /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: {last_mod}\r\nConnection: close\r\n\r\n"),
            false,
        );
        assert!(st_304_ims.starts_with("HTTP/1.1 304"), "{st_304_ims}");

        let (st_206, h_206, b_206) = send_raw(
            addr,
            "GET /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-9\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_206.starts_with("HTTP/1.1 206"), "{st_206}");
        assert_eq!(h_206.get("content-range").map(String::as_str), Some("bytes 4-9/16"));
        assert_eq!(&b_206, b"456789");

        let (st_206_head, h_206_head, b_206_head) = send_raw(
            addr,
            "HEAD /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
            true,
        );
        assert!(st_206_head.starts_with("HTTP/1.1 206"), "{st_206_head}");
        assert_eq!(h_206_head.get("content-length").map(String::as_str), Some("4"));
        assert_eq!(h_206_head.get("content-range").map(String::as_str), Some("bytes 0-3/16"));
        assert!(b_206_head.is_empty());

        let (st_416, h_416, _) = send_raw(
            addr,
            "GET /assets/sample.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=99-\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_416.starts_with("HTTP/1.1 416"), "{st_416}");
        assert_eq!(h_416.get("content-range").map(String::as_str), Some("bytes */16"));

        // 3. Server gzip compression + client transparent decompression
        let (st_gz, h_gz, b_gz) = send_raw(
            addr,
            "GET /big HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_gz.starts_with("HTTP/1.1 200"), "{st_gz}");
        assert_eq!(h_gz.get("content-encoding").map(String::as_str), Some("gzip"));
        assert_eq!(h_gz.get("vary").map(String::as_str), Some("Accept-Encoding"));
        assert!(b_gz.len() < big_payload.len());
        let plain = compress::gunzip(&b_gz, 64 * 1024).unwrap();
        assert_eq!(plain, big_payload.as_bytes());

        // Accept-Encoding: gzip;q=0 suppresses compression
        let (st_q0, h_q0, b_q0) = send_raw(
            addr,
            "GET /big HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_q0.starts_with("HTTP/1.1 200"), "{st_q0}");
        assert!(!h_q0.contains_key("content-encoding"));
        assert_eq!(b_q0, big_payload.as_bytes());

        // Small body skips compression even when Accept-Encoding: gzip
        let (st_sm, h_sm, b_sm) = send_raw(
            addr,
            "GET /small HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            false,
        );
        assert!(st_sm.starts_with("HTTP/1.1 200"), "{st_sm}");
        assert!(!h_sm.contains_key("content-encoding"));
        assert_eq!(&b_sm, b"tiny");

        // Conduit http.get transparent gzip decode end-to-end
        let mut client_vm = Vm::new();
        let url = Obj::str(format!("http://{}/big", addr));
        let client_res = client_vm
            .call_obj(&shared_mod, client_fid, &[], &[url])
            .unwrap();
        assert_eq!(
            client_res,
            Obj::str(format!("200:gzip:{}", big_payload.len()))
        );

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn http_observability_metrics_request_id_and_access_log_loopback_e2e() {
        use std::io::{BufRead, BufReader, Read, Write};

        let _reset_guard = crate::native::metrics::TEST_METRICS_RESET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::native::metrics::reset_all();

        let src = r#"
            import * as http from "cdt.http"

            func get_user(req: http.Request) -> http.Response {
                uid := req.params.get("id") ?? "0"
                rid := req.header("x-request-id") ?? "missing"
                return http.text("{uid}:{rid}")
            }

            func ping(_req: http.Request) -> http.Response {
                return http.text("pong")
            }

            router ObsApi "Observed HTTP Service" {
                metrics "/metrics"
                request_id true
                access_log true

                get "/users/:id" => get_user

                group "/limited" {
                    rate_limit 1 / 60s
                    get "/ping" => ping
                }
            }

            export func setup_router() -> http.Router {
                r := http.build<ObsApi>()
                r.workers(2)
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile observability e2e");
        let setup_fid = module.func_id("setup_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        fn raw_exchange(
            addr: std::net::SocketAddr,
            req: &str,
        ) -> (String, std::collections::HashMap<String, String>, String) {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut reader = BufReader::new(s);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).unwrap();
            let mut hdrs = std::collections::HashMap::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let vv = v.trim().to_string();
                    if kl == "content-length" {
                        content_len = vv.parse().unwrap_or(0);
                    }
                    hdrs.insert(kl, vv);
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            (status_line, hdrs, String::from_utf8_lossy(&body).into_owned())
        }

        // 1. Auto-generated X-Request-Id visible to handler and response
        let (st1, h1, b1) = raw_exchange(
            addr,
            "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(st1.starts_with("HTTP/1.1 200"), "{st1}");
        let gen_id = h1.get("x-request-id").expect("auto x-request-id").clone();
        assert_eq!(gen_id.len(), 32);
        assert_eq!(b1, format!("42:{}", gen_id));

        // 2. Valid incoming X-Request-Id is preserved
        let (st2, h2, b2) = raw_exchange(
            addr,
            "GET /users/99 HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: trace-abc.123\r\nConnection: close\r\n\r\n",
        );
        assert!(st2.starts_with("HTTP/1.1 200"), "{st2}");
        assert_eq!(h2.get("x-request-id").map(String::as_str), Some("trace-abc.123"));
        assert_eq!(b2, "99:trace-abc.123");

        // 3. Invalid X-Request-Id is replaced cleanly
        let (st3, h3, b3) = raw_exchange(
            addr,
            "GET /users/7 HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: bad id with spaces!\r\nConnection: close\r\n\r\n",
        );
        assert!(st3.starts_with("HTTP/1.1 200"), "{st3}");
        let repl_id = h3.get("x-request-id").unwrap();
        assert_eq!(repl_id.len(), 32);
        assert_ne!(repl_id, "bad id with spaces!");
        assert_eq!(b3, format!("7:{}", repl_id));

        // 4. Trigger rate_limit 429 to record http_rejected_total{reason="rate_limit"}
        let (sl1, _, _) = raw_exchange(
            addr,
            "GET /limited/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(sl1.starts_with("HTTP/1.1 200"), "{sl1}");
        let (sl2, hl2, _) = raw_exchange(
            addr,
            "GET /limited/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(sl2.starts_with("HTTP/1.1 429"), "{sl2}");
        assert!(hl2.contains_key("x-request-id"));

        // 5. Scrape built-in /metrics endpoint
        let (sm, hm, bm) = raw_exchange(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(sm.starts_with("HTTP/1.1 200"), "{sm}");
        assert_eq!(
            hm.get("content-type").map(String::as_str),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        assert!(
            bm.contains("http_requests_total{method=\"GET\",path=\"/users/:id\",status=\"200\"} 3"),
            "{bm}"
        );
        assert!(bm.contains("http_request_duration_seconds_count{method=\"GET\",path=\"/users/:id\"} 3"), "{bm}");
        assert!(bm.contains("http_in_flight_requests 1"), "{bm}");
        assert!(bm.contains("http_rejected_total{reason=\"rate_limit\"} 1"), "{bm}");

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }

    fn read_chunked_head_and_first(
        reader: &mut std::io::BufReader<TcpStream>,
    ) -> (String, std::collections::HashMap<String, String>) {
        use std::io::BufRead as _;
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let mut hdrs = std::collections::HashMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status_line, hdrs)
    }

    fn read_next_http_chunk(reader: &mut std::io::BufReader<TcpStream>) -> Option<Vec<u8>> {
        use std::io::{BufRead as _, Read as _};
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).unwrap();
        assert!(n > 0, "unexpected EOF waiting for chunk size");
        let hex = size_line.trim_end_matches(['\r', '\n']);
        let hex_only = hex.split(';').next().unwrap_or(hex).trim();
        let len = usize::from_str_radix(hex_only, 16)
            .unwrap_or_else(|e| panic!("invalid chunk size line {:?}: {}", size_line, e));
        if len == 0 {
            let mut trailer = String::new();
            reader.read_line(&mut trailer).unwrap();
            assert_eq!(trailer, "\r\n");
            return None;
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).unwrap();
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).unwrap();
        assert_eq!(&crlf, b"\r\n");
        Some(buf)
    }

    #[test]
    fn http_sse_streaming_keepalive_and_clean_close_loopback_e2e() {
        use std::io::Write as _;

        let src = r#"
            import * as http from "cdt.http"
            import * as chan from "cdt.chan"
            import * as time from "cdt.time"

            export func setup_router() -> http.Router {
                r := http.router()
                r.workers(2)

                r.get("/events", func(_req: http.Request) -> http.Response {
                    ch := chan.open<http.SseEvent>(4)
                    spawn {
                        ch.send(http.SseEvent(event: "open", id: "1", data: "hi", retry: 1000))
                        _s := time.sleep(120)
                        ch.send(http.SseEvent(data: "line1\nline2"))
                        ch.close()
                    }
                    return http.sse(ch, 50)
                })

                r.get("/chunks", func(_req: http.Request) -> http.Response {
                    ch := chan.open<Bytes | String>(4)
                    spawn {
                        ch.send("part1-")
                        _s := time.sleep(15)
                        ch.send(Bytes(""))
                        ch.send(Bytes("part2"))
                        ch.close()
                    }
                    return http.stream(ch, "text/plain; charset=utf-8")
                })

                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile SSE loopback test");
        let setup_fid = module.func_id("setup_router").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        // 1. SSE incremental delivery + keep-alive + clean chunk termination
        let mut sse_stream = TcpStream::connect(addr).unwrap();
        sse_stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sse_stream
            .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        sse_stream.flush().unwrap();

        let mut reader = std::io::BufReader::new(sse_stream);
        let (status, hdrs) = read_chunked_head_and_first(&mut reader);
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        assert_eq!(hdrs.get("content-type").map(String::as_str), Some("text/event-stream"));
        assert_eq!(hdrs.get("cache-control").map(String::as_str), Some("no-cache"));
        assert_eq!(hdrs.get("transfer-encoding").map(String::as_str), Some("chunked"));

        let mut chunks = Vec::new();
        while let Some(c) = read_next_http_chunk(&mut reader) {
            chunks.push(String::from_utf8(c).unwrap());
        }
        assert!(chunks.len() >= 3, "expected at least event + keepalive + event, got {:?}", chunks);
        assert_eq!(chunks[0], "event: open\nid: 1\nretry: 1000\ndata: hi\n\n");
        assert!(chunks[1..chunks.len() - 1].iter().any(|c| c == ": keep-alive\n\n"), "{:?}", chunks);
        assert_eq!(chunks.last().unwrap(), "data: line1\ndata: line2\n\n");

        // 2. http.stream with empty chunk skip + chunked parsing in client helper
        let mut raw_stream = TcpStream::connect(addr).unwrap();
        raw_stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        raw_stream
            .write_all(b"GET /chunks HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        raw_stream.flush().unwrap();
        let mut s_reader = std::io::BufReader::new(raw_stream);
        let (s_status, s_hdrs) = read_chunked_head_and_first(&mut s_reader);
        assert!(s_status.starts_with("HTTP/1.1 200"), "{s_status}");
        assert_eq!(s_hdrs.get("transfer-encoding").map(String::as_str), Some("chunked"));
        let mut body_parts = String::new();
        while let Some(c) = read_next_http_chunk(&mut s_reader) {
            body_parts.push_str(&String::from_utf8(c).unwrap());
        }
        assert_eq!(body_parts, "part1-part2");

        // Also test client HTTP GET against chunked stream endpoint
        let resp = crate::native::http::http_client_request_checked(
            "GET",
            &format!("http://{}/chunks", addr),
            "",
            &[],
            &Permissions::allow_all(),
        )
        .unwrap();
        let Obj::Record(rrec) = resp else { panic!("expected Response") };
        assert_eq!(rrec.get_scalar(0), 200);
        assert_eq!(rrec.get_obj(0).format_obj(), "part1-part2");

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
    }

    #[test]
    fn http_stream_disconnect_backpressure_and_shutdown_loopback_e2e() {
        check_stream_shutdown(false);
    }

    #[test]
    fn http_stream_router_cancel_before_listener_stop_loopback_e2e() {
        check_stream_shutdown(true);
    }

    fn check_stream_shutdown(cancel_router_first: bool) {
        use std::io::Write as _;

        let src = r#"
            import * as http from "cdt.http"
            import * as chan from "cdt.chan"
            import * as time from "cdt.time"

            export func setup(st: chan.Chan<String>) -> http.Router {
                r := http.router()
                r.workers(2)

                // Bounded Chan(2): producer will block once consumer stops reading / closes,
                // then unblock with send() == false when reactor closes channel.
                r.get("/flood", func(_req: http.Request) -> http.Response {
                    ch := chan.open<http.SseEvent>(2)
                    spawn {
                        var i = 0
                        while true {
                            ok := ch.send(http.SseEvent("msg-{i}"))
                            if !ok {
                                st.try_send("flood_stopped")
                                return
                            }
                            i = i + 1
                            _s := time.sleep(10)
                        }
                    }
                    return http.sse(ch, 5000)
                })

                // Idle SSE connection: waits until channel closes on shutdown.
                r.get("/idle", func(_req: http.Request) -> http.Response {
                    ch := chan.open<http.SseEvent>(2)
                    spawn {
                        ch.send(http.SseEvent("ready"))
                        while ch.send(http.SseEvent("tick")) {
                            _s := time.sleep(20)
                        }
                        st.try_send("idle_stopped")
                    }
                    return http.sse(ch, 5000)
                })

                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile disconnect/shutdown test");
        let setup_fid = module.func_id("setup").unwrap();
        let st_chan = crate::native::chan::open_channel_arc(16);
        let st_obj = crate::native::chan::make_chan_handle(Arc::clone(&st_chan));
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[st_obj]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        // 1. Abrupt client disconnect on /flood must close bounded Chan and wake blocked producer.
        {
            let mut conn = TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(b"GET /flood HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            conn.flush().unwrap();
            let mut reader = std::io::BufReader::new(conn);
            let (st, _) = read_chunked_head_and_first(&mut reader);
            assert!(st.starts_with("HTTP/1.1 200"), "{st}");
            let first = read_next_http_chunk(&mut reader).unwrap();
            assert!(String::from_utf8_lossy(&first).contains("data: msg-"));
            // Drop reader + socket abruptly!
        }
        let stopped_ev = st_chan
            .recv_timeout(3_000)
            .expect("producer must observe channel closure after client disconnect");
        assert_eq!(stopped_ev.format_obj(), "flood_stopped");

        // 2. Server stop() while an /idle SSE client is connected must close stream & channel promptly.
        let mut idle_conn = TcpStream::connect(addr).unwrap();
        idle_conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        idle_conn
            .write_all(b"GET /idle HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        idle_conn.flush().unwrap();
        let mut idle_reader = std::io::BufReader::new(idle_conn);
        let (ist, _) = read_chunked_head_and_first(&mut idle_reader);
        assert!(ist.starts_with("HTTP/1.1 200"), "{ist}");
        let ready = read_next_http_chunk(&mut idle_reader).unwrap();
        assert_eq!(String::from_utf8_lossy(&ready), "data: ready\n\n");

        let stop_listener = || {
            stop_flag.store(true, Ordering::Release);
            wake_socket_addr(addr);
            srv_thread.join().unwrap();
        };
        let idle_stopped = if cancel_router_first {
            // Router.stop() cancels the router before waking the listener. Hold
            // the listener open so transport teardown cannot mask the race.
            init_vm.host.routers[rid].cancel_active();
            let event = st_chan.recv_timeout(3_000);
            stop_listener();
            event
        } else {
            stop_listener();
            st_chan.recv_timeout(3_000)
        }
        .expect("idle SSE producer must exit promptly on server shutdown");
        assert_eq!(idle_stopped.format_obj(), "idle_stopped");
        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
    }

    #[test]
    fn http_ws_server_client_echo_binary_fragmentation_ping_close_loopback_e2e() {
        use std::io::{Read as _, Write as _};
        use crate::native::ws::{
            OP_CONT, OP_PING, OP_TEXT, WsDecodedFrame, WsFrameDecoder,
            compute_ws_accept, encode_ws_close_frame, encode_ws_frame,
        };

        let raw_exchange = |addr: std::net::SocketAddr, req: &str| {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut r = std::io::BufReader::new(s);
            let (st, hdrs) = read_chunked_head_and_first(&mut r);
            (st, hdrs, String::new())
        };

        let src = r#"
            import * as http from "cdt.http"
            import * as ws from "cdt.ws"

            func handle_echo(conn: ws.WsConn) -> Void {
                while true {
                    switch conn.recv() {
                        case ws.WsMessage(m):
                            if m.is_text() {
                                conn.send_text("echo:{m.text}")
                            } else {
                                conn.send_bytes(m.data)
                            }
                        case Nil:
                            return
                        case ws.WsError(_e):
                            return
                    }
                }
            }

            func auth_guard(req: http.Request) -> String | http.Response {
                tok := req.header("x-auth") ?? ""
                if tok != "ok" {
                    return http.response(401, "unauthorized")
                }
                return "ok"
            }

            func handle_guarded(conn: ws.WsConn, _req: http.Request, user: String) -> Void {
                conn.send_text("guard:{user}")
                conn.close(1000, "done")
            }

            router WsTestApi {
                cors "http://allowed.example"
                ws "/echo" => handle_echo
                guard auth_guard {
                    ws "/guarded" => handle_guarded
                }
            }

            export func setup_router() -> http.Router {
                r := http.build<WsTestApi>()
                r.ws_protocols(["chat.v1", "chat.v2"]).ws_limits(1048576, 4194304)
                r.workers(2)
                return r
            }

            export func run_client_checks(url_echo: String, url_guarded: String) -> String {
                hdrs := Map.from([
                    ("Origin", "http://allowed.example"),
                    ("Sec-WebSocket-Protocol", "chat.v2")
                ])
                c := ws.connect(url_echo, hdrs, false)
                switch c {
                    case ws.WsError(e):
                        return "connect_err:{e.kind}:{e.message}"
                    case ws.WsConn(conn):
                        proto := conn.protocol() ?? "none"
                        path := conn.path()
                        closed_before := conn.is_closed()

                        conn.send_text("hello")
                        var r_txt = ""
                        switch conn.recv() {
                            case ws.WsMessage(m):
                                if m.is_text() { r_txt = m.text }
                            case Nil:
                                return "unexpected_nil_1"
                            case ws.WsError(e):
                                return "recv1_err:{e.kind}"
                        }

                        conn.send_bytes(Bytes("bin-data"))
                        var r_bin_len = 0
                        var r_bin_flag = false
                        switch conn.recv() {
                            case ws.WsMessage(m):
                                r_bin_flag = m.is_binary()
                                r_bin_len = m.data.len()
                            case Nil:
                                return "unexpected_nil_2"
                            case ws.WsError(e):
                                return "recv2_err:{e.kind}"
                        }

                        conn.ping(Bytes("hi"))
                        conn.close(1000, "bye")
                        var closed_nil = false
                        switch conn.recv_timeout(2000) {
                            case Nil:
                                closed_nil = true
                            case ws.WsMessage(m):
                                return "unexpected_msg_after_close:{m.kind}"
                            case ws.WsError(e):
                                return "unexpected_err_after_close:{e.kind}"
                        }
                        closed_after := conn.is_closed()

                        var guard_msg = ""
                        ghdrs := Map.from([
                            ("Origin", "http://allowed.example"),
                            ("X-Auth", "ok")
                        ])
                        switch ws.connect(url_guarded, ghdrs, false) {
                            case ws.WsError(e):
                                return "guard_conn_err:{e.kind}:{e.message}"
                            case ws.WsConn(gc):
                                switch gc.recv() {
                                    case ws.WsMessage(gm):
                                        guard_msg = gm.text
                                    case Nil:
                                    case ws.WsError(_):
                                }
                                gc.close()
                        }

                        var ssrf_kind = "none"
                        switch ws.connect(url_echo, hdrs, true) {
                            case ws.WsConn(sc):
                                sc.close()
                            case ws.WsError(e):
                                ssrf_kind = e.kind
                        }

                        return "{proto}:{path}:{closed_before}:{r_txt}:{r_bin_flag}:{r_bin_len}:{closed_nil}:{closed_after}:{guard_msg}:{ssrf_kind}"
                }
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile ws loopback test");
        let setup_fid = module.func_id("setup_router").unwrap();
        let client_fid = module.func_id("run_client_checks").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_mod = Arc::clone(&shared_mod);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                srv_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        // 1. Run Conduit ws.connect client checks (protocol, text, binary, ping, close, guard, SSRF).
        let url_echo = format!("ws://{}/echo", addr);
        let url_guarded = format!("ws://{}/guarded", addr);
        let mut client_vm = Vm::new();
        let res = client_vm
            .call_obj(&shared_mod, client_fid, &[], &[Obj::str(&url_echo), Obj::str(&url_guarded)])
            .unwrap();
        assert_eq!(
            res.format_obj(),
            "chat.v2:/echo:false:echo:hello:true:8:true:true:guard:ok:blocked_addr"
        );

        // 2. Raw RFC 6455 fragmentation + interleaved Ping/Pong + Close handshake
        {
            let mut raw = TcpStream::connect(addr).unwrap();
            raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let key = "dGhlIHNhbXBsZSBub25jZQ==";
            let req = format!(
                "GET /echo HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://allowed.example\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
                addr, key
            );
            raw.write_all(req.as_bytes()).unwrap();
            raw.flush().unwrap();

            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let head_end;
            loop {
                let n = raw.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = crate::native::http::find_crlf_crlf(&buf) {
                    head_end = pos;
                    break;
                }
            }
            let head = std::str::from_utf8(&buf[..head_end - 4]).unwrap();
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            let expected_accept = compute_ws_accept(key);
            assert!(head.to_ascii_lowercase().contains(&expected_accept.to_ascii_lowercase()), "{head}");

            // Masked client frames: OP_TEXT (fin=0), OP_PING, OP_CONT (fin=1)
            let mask1 = [1u8, 2, 3, 4];
            let mut f1 = encode_ws_frame(OP_TEXT, b"frag-", Some(mask1));
            f1[0] &= !0x80; // clear FIN bit
            let f_ping = encode_ws_frame(OP_PING, b"hb", Some([5, 6, 7, 8]));
            let f2 = encode_ws_frame(OP_CONT, b"done", Some([9, 10, 11, 12]));
            raw.write_all(&f1).unwrap();
            raw.write_all(&f_ping).unwrap();
            raw.write_all(&f2).unwrap();
            raw.flush().unwrap();

            let mut dec = WsFrameDecoder::new(false, 65536, 65536);
            dec.feed(&buf[head_end..]);
            let mut got = Vec::new();
            while got.len() < 2 {
                if let Some(fr) = dec.next_frame().unwrap() {
                    got.push(fr);
                } else {
                    let n = raw.read(&mut tmp).unwrap();
                    assert!(n > 0);
                    dec.feed(&tmp[..n]);
                }
            }
            assert_eq!(got[0], WsDecodedFrame::Pong(b"hb".to_vec()));
            assert_eq!(got[1], WsDecodedFrame::Text("echo:frag-done".to_string()));

            let f_close = encode_ws_close_frame(Some(1000), "bye", Some([13, 14, 15, 16]));
            raw.write_all(&f_close).unwrap();
            raw.flush().unwrap();
            loop {
                if let Some(fr) = dec.next_frame().unwrap() {
                    assert!(matches!(fr, WsDecodedFrame::Close(Some(1000), _)), "got {:?}", fr);
                    break;
                }
                let n = raw.read(&mut tmp).unwrap();
                assert!(n > 0, "expected Close echo before EOF");
                dec.feed(&tmp[..n]);
            }
        }

        // 3. Guard rejection (401)
        let (st_401, _, _) = raw_exchange(
            addr,
            "GET /guarded HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://allowed.example\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        assert!(st_401.starts_with("HTTP/1.1 401"), "{st_401}");

        // 4. Plain GET without Upgrade -> 426 Upgrade Required
        let (st_426, hdr_426, _) = raw_exchange(
            addr,
            "GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(st_426.starts_with("HTTP/1.1 426"), "{st_426}");
        assert_eq!(hdr_426.get("upgrade").map(String::as_str), Some("websocket"));

        // 5. Origin mismatch -> 403 Forbidden
        let (st_403, _, _) = raw_exchange(
            addr,
            "GET /echo HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://evil.example\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        assert!(st_403.starts_with("HTTP/1.1 403"), "{st_403}");

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
    }

    #[test]
    fn http_ws_reactor_churn_fd_leak_and_shutdown_loopback_e2e() {
        use std::io::{Read as _, Write as _};
        use crate::native::ws::{
            OP_TEXT, encode_ws_close_frame, encode_ws_frame,
        };

        let src = r#"
            import * as http from "cdt.http"
            import * as ws from "cdt.ws"
            import * as chan from "cdt.chan"

            export func setup(st: chan.Chan<String>) -> http.Router {
                r := http.router()
                r.workers(2)

                r.ws("/ws", func(conn: ws.WsConn) -> Void {
                    while true {
                        switch conn.recv() {
                            case ws.WsMessage(m):
                                if m.is_text() {
                                    conn.send_text("ok:{m.text}")
                                }
                            case Nil:
                                st.try_send("ws_done")
                                return
                            case ws.WsError(_e):
                                st.try_send("ws_err")
                                return
                        }
                    }
                })

                r.get("/events", func(_req: http.Request) -> http.Response {
                    ch := chan.open<http.SseEvent>(4)
                    ch.try_send(http.SseEvent("tick"))
                    ch.close()
                    return http.sse(ch)
                })

                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile ws churn test");
        let setup_fid = module.func_id("setup").unwrap();
        let st_chan = crate::native::chan::open_channel_arc(64);
        let st_obj = crate::native::chan::make_chan_handle(Arc::clone(&st_chan));
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[st_obj]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let open_ws = || -> TcpStream {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                addr
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if crate::native::http::find_crlf_crlf(&buf).is_some() {
                    assert!(std::str::from_utf8(&buf).unwrap().starts_with("HTTP/1.1 101"));
                    break;
                }
            }
            s
        };

        // 1. Rapid churn: 20 WS connections (alternating clean close vs abrupt drop) + SSE calls
        for i in 0..20usize {
            let mut ws = open_ws();
            let f = encode_ws_frame(OP_TEXT, format!("c{}", i).as_bytes(), Some([1, 2, 3, 4]));
            ws.write_all(&f).unwrap();
            if i % 2 == 0 {
                let c = encode_ws_close_frame(Some(1000), "", Some([5, 6, 7, 8]));
                let _ = ws.write_all(&c);
                let _ = ws.flush();
            }
            drop(ws);

            if i % 5 == 0 {
                let mut sse = TcpStream::connect(addr).unwrap();
                sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                sse.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                sse.flush().unwrap();
                let mut r = std::io::BufReader::new(sse);
                let (st, _) = read_chunked_head_and_first(&mut r);
                assert!(st.starts_with("HTTP/1.1 200"), "{st}");
                let chunk = read_next_http_chunk(&mut r).unwrap();
                assert_eq!(chunk, b"data: tick\n\n");
            }
        }

        // Wait for all 20 churned handlers to report exit
        for i in 0..20 {
            let ev = st_chan
                .recv_timeout(3_000)
                .unwrap_or_else(|| panic!("timed out waiting for churned handler {}", i));
            let s = ev.format_obj();
            assert!(s == "ws_done" || s == "ws_err", "{s}");
        }

        // 2. Leave 2 idle WS connections open and trigger clean server shutdown
        let mut idle1 = open_ws();
        let mut idle2 = open_ws();

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();

        for _ in 0..2 {
            let ev = st_chan
                .recv_timeout(3_000)
                .expect("idle WS handler must exit on server shutdown");
            let s = ev.format_obj();
            assert!(s == "ws_done" || s == "ws_err", "{s}");
        }

        // Idle sockets observe Close or EOF promptly without hanging
        let mut drain = [0u8; 256];
        let _ = idle1.read(&mut drain);
        let _ = idle2.read(&mut drain);

        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
    }

    #[test]
    fn http_ws_spawn_cancel_and_interruptible_sleep_loopback_e2e() {
        use std::io::{Read as _, Write as _};
        use std::time::Instant;
        use crate::native::ws::{
            OP_TEXT, WsDecodedFrame, WsFrameDecoder, encode_ws_frame,
        };

        let src = r#"
            import * as http from "cdt.http"
            import * as ws from "cdt.ws"
            import * as chan from "cdt.chan"
            import * as time from "cdt.time"

            func bg_sleep_helper(st: chan.Chan<String>) -> Void | time.TimeError {
                st.try_send("http_bg_started")
                switch time.sleep(30000) {
                    case time.TimeError(_e):
                        st.try_send("http_bg_cancelled")
                    case Void:
                        st.try_send("http_bg_full")
                }
            }

            export func setup(st: chan.Chan<String>) -> http.Router {
                r := http.router()
                r.workers(2)

                r.ws("/ws", func(conn: ws.WsConn) -> Void {
                    spawn {
                        st.try_send("hb_started")
                        while !conn.is_closed() {
                            _s := time.sleep(30000)
                            if !conn.is_closed() {
                                _sent := conn.send_text("hb")
                            }
                        }
                        st.try_send("hb_exited")
                    }
                    while true {
                        switch conn.recv() {
                            case ws.WsMessage(m):
                                if m.is_text() {
                                    _ok := conn.send_text("echo:{m.text}")
                                }
                            case Nil:
                                return
                            case ws.WsError(_e):
                                return
                        }
                    }
                })

                r.ws("/close_me", func(conn: ws.WsConn) -> Void {
                    spawn {
                        st.try_send("close_hb_started")
                        while !conn.is_closed() {
                            _s := time.sleep(30000)
                        }
                        st.try_send("close_hb_exited")
                    }
                    _w := time.sleep(10)
                    _c := conn.close(1000, "done")
                })

                r.get("/bg", func(_req: http.Request) -> http.Response {
                    spawn {
                        _r := bg_sleep_helper(st)
                    }
                    return http.text("ok")
                })

                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile ws cancel loopback test");
        let setup_fid = module.func_id("setup").unwrap();
        let st_chan = crate::native::chan::open_channel_arc(64);
        let st_obj = crate::native::chan::make_chan_handle(Arc::clone(&st_chan));
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[st_obj]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let open_ws = |path: &str| -> TcpStream {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if crate::native::http::find_crlf_crlf(&buf).is_some() {
                    assert!(std::str::from_utf8(&buf).unwrap().starts_with("HTTP/1.1 101"));
                    break;
                }
            }
            s
        };

        // 1. Two WS clients on /ws; dropping c1 must wake c1's 30s sleep immediately without affecting c2.
        let c1 = open_ws("/ws");
        let mut c2 = open_ws("/ws");
        assert_eq!(st_chan.recv_timeout(2_000).unwrap().format_obj(), "hb_started");
        assert_eq!(st_chan.recv_timeout(2_000).unwrap().format_obj(), "hb_started");

        let drop_t0 = Instant::now();
        drop(c1);
        let ev1 = st_chan
            .recv_timeout(1_500)
            .expect("WS peer disconnect must wake 30s time.sleep promptly");
        assert_eq!(ev1.format_obj(), "hb_exited");
        assert!(
            drop_t0.elapsed() < Duration::from_millis(1500),
            "disconnect wakeup took {:?}",
            drop_t0.elapsed()
        );

        // c2 must still be open and responsive
        let ping_frame = encode_ws_frame(OP_TEXT, b"still-alive", Some([1, 2, 3, 4]));
        c2.write_all(&ping_frame).unwrap();
        c2.flush().unwrap();
        let mut dec = WsFrameDecoder::new(false, 65536, 65536);
        let mut tmp = [0u8; 256];
        loop {
            if let Some(WsDecodedFrame::Text(txt)) = dec.next_frame().unwrap() {
                assert_eq!(txt, "echo:still-alive");
                break;
            }
            let n = c2.read(&mut tmp).unwrap();
            assert!(n > 0);
            dec.feed(&tmp[..n]);
        }

        // 2. Server-initiated conn.close() must cancel the WS handler's spawned 30s sleep.
        let _c3 = open_ws("/close_me");
        assert_eq!(
            st_chan.recv_timeout(2_000).unwrap().format_obj(),
            "close_hb_started"
        );
        let close_ev = st_chan
            .recv_timeout(1_500)
            .expect("server conn.close() must wake spawned 30s time.sleep");
        assert_eq!(close_ev.format_obj(), "close_hb_exited");

        // 3. HTTP spawn task with 30s time.sleep + c2 idle WS connection must exit immediately on server stop.
        let mut http_req = TcpStream::connect(addr).unwrap();
        http_req
            .write_all(b"GET /bg HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut http_resp = String::new();
        let _ = http_req.read_to_string(&mut http_resp);
        assert!(http_resp.contains("ok"), "{http_resp}");
        assert_eq!(
            st_chan.recv_timeout(2_000).unwrap().format_obj(),
            "http_bg_started"
        );

        let stop_t0 = Instant::now();
        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();

        let mut remaining = [
            st_chan
                .recv_timeout(1_500)
                .expect("expected first shutdown cancellation event")
                .format_obj(),
            st_chan
                .recv_timeout(1_500)
                .expect("expected second shutdown cancellation event")
                .format_obj(),
        ];
        remaining.sort();
        assert_eq!(remaining, ["hb_exited", "http_bg_cancelled"]);

        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
        assert!(
            stop_t0.elapsed() < Duration::from_millis(1500),
            "shutdown + spawn cancel drain took {:?}",
            stop_t0.elapsed()
        );
    }

    #[test]
    fn http_topic_broadcast_ws_and_sse_loopback_e2e() {
        use std::io::{Read as _, Write as _};
        use crate::native::ws::{WsDecodedFrame, WsFrameDecoder};

        let _ = crate::native::topic::drop_topic("e2e_ws_broadcast_044");
        let _ = crate::native::topic::drop_topic("e2e_sse_broadcast_044");

        let src = r#"
            import * as http from "cdt.http"
            import * as ws from "cdt.ws"
            import * as topic from "cdt.topic"
            import * as chan from "cdt.chan"

            struct ChatMsg {
                room: String,
                body: String,
            }

            export func setup(st: chan.Chan<String>) -> http.Router {
                r := http.router()
                r.workers(2)

                r.ws("/ws", func(conn: ws.WsConn) -> Void {
                    t := topic.open<ChatMsg>("e2e_ws_broadcast_044")
                    t.join(conn)
                    st.try_send("ws_joined")
                    while true {
                        switch conn.recv() {
                            case ws.WsMessage(_m):
                                _noop := 0
                            case Nil:
                                st.try_send("ws_left")
                                return
                            case ws.WsError(_e):
                                st.try_send("ws_left")
                                return
                        }
                    }
                })

                r.get("/events", func(_req: http.Request) -> http.Response {
                    sse_t := topic.open<http.SseEvent>("e2e_sse_broadcast_044")
                    return http.sse(sse_t.subscribe(64))
                })

                r.post("/broadcast", func(req: http.Request) -> http.Response {
                    msg := req.query.get("msg") ?? req.body
                    ws_t := topic.open<ChatMsg>("e2e_ws_broadcast_044")
                    sse_t := topic.open<http.SseEvent>("e2e_sse_broadcast_044")
                    ws_cnt := ws_t.publish(ChatMsg(room: "general", body: msg))
                    sse_cnt := sse_t.publish(http.SseEvent(event: "msg", id: nil, data: msg, retry: nil))
                    return http.text("{ws_cnt}:{sse_cnt}")
                })

                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile topic e2e test");
        let setup_fid = module.func_id("setup").unwrap();
        let st_chan = crate::native::chan::open_channel_arc(64);
        let st_obj = crate::native::chan::make_chan_handle(Arc::clone(&st_chan));
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[st_obj]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let open_ws = || -> (TcpStream, WsFrameDecoder) {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(end) = crate::native::http::find_crlf_crlf(&buf) {
                    assert!(std::str::from_utf8(&buf[..end]).unwrap().starts_with("HTTP/1.1 101"));
                    let mut dec = WsFrameDecoder::new(false, 65536, 65536);
                    if end < buf.len() {
                        dec.feed(&buf[end..]);
                    }
                    return (s, dec);
                }
            }
        };

        let (mut ws1, _dec1) = open_ws();
        let (mut ws2, mut dec2) = open_ws();
        let mut dec1 = _dec1;
        assert_eq!(st_chan.recv_timeout(2_000).unwrap().format_obj(), "ws_joined");
        assert_eq!(st_chan.recv_timeout(2_000).unwrap().format_obj(), "ws_joined");

        // Open SSE subscriber and wait for 200 OK header frame
        let mut sse = TcpStream::connect(addr).unwrap();
        sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sse.write_all(
            format!("GET /events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        sse.flush().unwrap();
        let mut sse_buf = Vec::new();
        loop {
            let mut tmp = [0u8; 512];
            let n = sse.read(&mut tmp).unwrap();
            assert!(n > 0);
            sse_buf.extend_from_slice(&tmp[..n]);
            if let Some(end) = crate::native::http::find_crlf_crlf(&sse_buf) {
                let head = std::str::from_utf8(&sse_buf[..end]).unwrap();
                assert!(head.contains("200 OK") && head.contains("text/event-stream"), "{head}");
                break;
            }
        }

        let post_broadcast = |msg: &str| -> String {
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.write_all(
                format!(
                    "POST /broadcast?msg={msg} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            c.flush().unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        };

        let read_ws_text = |s: &mut TcpStream, dec: &mut WsFrameDecoder| -> String {
            let mut tmp = [0u8; 512];
            loop {
                if let Some(WsDecodedFrame::Text(txt)) = dec.next_frame().unwrap() {
                    return txt;
                }
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                dec.feed(&tmp[..n]);
            }
        };

        // 1st broadcast -> delivered to 2 WS clients + 1 SSE client
        let resp1 = post_broadcast("hello1");
        assert!(resp1.ends_with("2:1"), "expected 2:1, got {resp1}");
        let w1_m1 = read_ws_text(&mut ws1, &mut dec1);
        let w2_m1 = read_ws_text(&mut ws2, &mut dec2);
        assert!(w1_m1.contains("general") && w1_m1.contains("hello1"), "{w1_m1}");
        assert!(w2_m1.contains("general") && w2_m1.contains("hello1"), "{w2_m1}");

        while !String::from_utf8_lossy(&sse_buf).contains("data: hello1") {
            let mut tmp = [0u8; 512];
            let n = sse.read(&mut tmp).unwrap();
            assert!(n > 0);
            sse_buf.extend_from_slice(&tmp[..n]);
        }

        // Disconnect ws1; ws2 and SSE must remain subscribed and receive 2nd broadcast
        drop(ws1);
        assert_eq!(st_chan.recv_timeout(2_000).unwrap().format_obj(), "ws_left");

        let resp2 = post_broadcast("hello2");
        assert!(resp2.ends_with("1:1"), "expected 1:1 after ws1 disconnect, got {resp2}");
        let w2_m2 = read_ws_text(&mut ws2, &mut dec2);
        assert!(w2_m2.contains("general") && w2_m2.contains("hello2"), "{w2_m2}");
        while !String::from_utf8_lossy(&sse_buf).contains("data: hello2") {
            let mut tmp = [0u8; 512];
            let n = sse.read(&mut tmp).unwrap();
            assert!(n > 0);
            sse_buf.extend_from_slice(&tmp[..n]);
        }

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
        let _ = crate::native::topic::drop_topic("e2e_ws_broadcast_044");
        let _ = crate::native::topic::drop_topic("e2e_sse_broadcast_044");
    }

    #[test]
    fn http_ws_typed_json_validation_and_error_recovery_loopback_e2e() {
        let src = r#"
            import * as http from "cdt.http"
            import * as ws from "cdt.ws"
            import * as validation from "cdt.validation"

            enum ClientMsg {
                Say(text: String @validation.not_empty @validation.max_len(16)),
                Ping,
            }

            enum ServerMsg {
                Reply(text: String),
                Pong,
                Err(kind: String, message: String),
            }

            export func setup() -> http.Router {
                r := http.router()
                r.workers(2)

                r.ws("/rpc", func(conn: ws.WsConn) -> Void {
                    while true {
                        switch conn.recv_json<ClientMsg>() {
                            case ClientMsg(msg):
                                switch msg {
                                    case ClientMsg.Say(txt):
                                        _s := conn.send_json(ServerMsg.Reply(text: "echo:{txt}"))
                                    case ClientMsg.Ping:
                                        _s := conn.send_json(ServerMsg.Pong)
                                }
                            case Nil:
                                return
                            case ws.WsError(e):
                                if e.kind == "decode_error" || e.kind == "validation_failed" || e.kind == "protocol_error" {
                                    _s := conn.send_json(ServerMsg.Err(kind: e.kind, message: e.message))
                                } else {
                                    return
                                }
                        }
                    }
                })

                return r
            }

            func describe_server(m: ServerMsg) -> String {
                switch m {
                    case ServerMsg.Reply(t):
                        return "reply:{t}"
                    case ServerMsg.Pong:
                        return "pong"
                    case ServerMsg.Err(k, _msg):
                        return "err:{k}"
                }
            }

            func recv_step(c: ws.WsConn) -> String {
                switch c.recv_json_timeout<ServerMsg>(2000) {
                    case ServerMsg(m):
                        return describe_server(m)
                    case Nil:
                        return "timeout"
                    case ws.WsError(e):
                        return "ws_err:{e.kind}:{e.message}"
                }
            }

            export func run_client(port: Int) -> String {
                c := switch ws.connect("ws://127.0.0.1:{port}/rpc") {
                    case ws.WsConn(conn): conn
                    case ws.WsError(e): return "connect_err:{e.kind}:{e.message}"
                }

                _s1 := c.send_json(ClientMsg.Say(text: "hello"))
                r1 := recv_step(c)

                _s_ping := c.send_json(ClientMsg.Ping)
                r_ping := recv_step(c)

                // Invalid JSON must yield decode_error without tearing down the connection
                _s2 := c.send_text("{not_valid_json")
                r2 := recv_step(c)

                // Validation failure (@validation.not_empty) must yield validation_failed without tearing down
                _s3 := c.send_json(ClientMsg.Say(text: ""))
                r3 := recv_step(c)

                // Binary frame must yield protocol_error without tearing down
                _s4 := c.send_bytes(Bytes("rawbin"))
                r4 := recv_step(c)

                // Idle timeout check
                r_to := switch c.recv_json_timeout<ServerMsg>(25) {
                    case ServerMsg(_): "unexpected_msg"
                    case Nil: "idle_nil"
                    case ws.WsError(e): "unexpected_err:{e.kind}"
                }

                // Connection remains healthy after all error cases
                _s5 := c.send_json(ClientMsg.Say(text: "still-ok"))
                r5 := recv_step(c)

                _cl := c.close(1000, "bye")
                return "{r1}|{r_ping}|{r2}|{r3}|{r4}|{r_to}|{r5}"
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile ws typed json e2e");
        let setup_fid = module.func_id("setup").unwrap();
        let client_fid = module.func_id("run_client").unwrap();

        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };

        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let client_mod = Arc::clone(&shared_mod);
        let srv_stop = Arc::clone(&stop_flag);
        let tracker_wait = Arc::clone(&spawn_tracker);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let mut cli_vm = Vm::new();
        let out = cli_vm
            .call_obj(&client_mod, client_fid, &[addr.port() as u64], &[])
            .unwrap();
        assert_eq!(
            out.format_obj(),
            "reply:echo:hello|pong|err:decode_error|err:validation_failed|err:protocol_error|idle_nil|reply:echo:still-ok"
        );

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
        tracker_wait.wait_idle(Duration::from_secs(2));
        assert_eq!(tracker_wait.active_count(), 0);
    }

    #[test]
    fn http_sse_handle_backed_producer_survives_handler_return() {
        use std::io::Write as _;
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let src = r#"
            import * as chan from "cdt.chan"
            import * as http from "cdt.http"
            import * as time from "cdt.time"

            export func setup() -> http.Router {
                r := http.router()
                r.workers(1)
                r.get("/events", func(_req: http.Request) -> http.Response {
                    ch := chan.open<http.SseEvent>(2)
                    _producer := spawn {
                        _s := time.sleep(40)
                        ch.send(http.SseEvent("hello"))
                        ch.close()
                    }
                    return http.sse(ch)
                })
                return r
            }
        "#;

        let module = crate::frontend::compile_source(src).expect("compile scoped SSE test");
        let setup_fid = module.func_id("setup").unwrap();
        let mut init_vm = Vm::new();
        let router_obj = init_vm.call_obj(&module, setup_fid, &[], &[]).unwrap();
        let Obj::Record(router_sd) = router_obj else {
            panic!("expected Router");
        };
        let rid = router_sd.get_scalar(0) as usize;
        let stop_flag = Arc::clone(&init_vm.host.routers[rid].stop_flag);
        let routers = init_vm.host.routers.clone();
        let spawn_tracker = Arc::clone(&init_vm.host.spawn_tracker);
        let permissions = Arc::clone(&init_vm.host.permissions);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_mod = Arc::new(module);
        let srv_stop = Arc::clone(&stop_flag);
        let srv_thread = std::thread::spawn(move || {
            serve_http_listener(
                shared_mod,
                routers,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                spawn_tracker,
                None,
                permissions,
                None,
                rid,
                listener,
                srv_stop,
                false,
            );
        });

        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        conn.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        conn.flush().unwrap();
        let mut reader = std::io::BufReader::new(conn);
        let (st, _) = read_chunked_head_and_first(&mut reader);
        assert!(st.starts_with("HTTP/1.1 200"), "{st}");
        let ev = read_next_http_chunk(&mut reader).unwrap();
        assert_eq!(String::from_utf8_lossy(&ev), "data: hello\n\n");

        stop_flag.store(true, Ordering::Release);
        wake_socket_addr(addr);
        srv_thread.join().unwrap();
    }
}
