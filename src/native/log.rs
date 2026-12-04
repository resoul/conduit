use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOG_DEBUG: u8 = 0;
pub const LOG_INFO: u8 = 1;
pub const LOG_WARN: u8 = 2;
pub const LOG_ERROR: u8 = 3;
pub const LOG_SET_LEVEL: u8 = 4;
pub const LOG_SET_JSON: u8 = 5;
pub const LOG_GET_LEVEL: u8 = 6;

static MIN_LEVEL: AtomicU8 = AtomicU8::new(LOG_INFO);
static JSON_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_log_level(level: &str) {
    let code = match level.trim().to_ascii_lowercase().as_str() {
        "debug" => LOG_DEBUG,
        "info" => LOG_INFO,
        "warn" | "warning" => LOG_WARN,
        "error" => LOG_ERROR,
        _ => return,
    };
    MIN_LEVEL.store(code, Ordering::Relaxed);
}

pub fn get_log_level() -> &'static str {
    match MIN_LEVEL.load(Ordering::Relaxed) {
        LOG_DEBUG => "debug",
        LOG_INFO => "info",
        LOG_WARN => "warn",
        _ => "error",
    }
}

pub fn set_log_json(enabled: bool) {
    JSON_MODE.store(enabled, Ordering::Relaxed);
}

fn utc_iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hour, min, sec)
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn push_sanitized_text(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
}

pub fn format_log_line(level: u8, msg: &str) -> Option<String> {
    if level < MIN_LEVEL.load(Ordering::Relaxed) {
        return None;
    }
    let ts = utc_iso_now();
    let (lower, upper) = match level {
        LOG_DEBUG => ("debug", "DEBUG"),
        LOG_INFO => ("info", "INFO "),
        LOG_WARN => ("warn", "WARN "),
        _ => ("error", "ERROR"),
    };
    if JSON_MODE.load(Ordering::Relaxed) {
        let mut escaped = String::with_capacity(msg.len());
        push_json_escaped(&mut escaped, msg);
        Some(format!(
            r#"{{"ts":"{}","level":"{}","msg":"{}"}}"#,
            ts, lower, escaped
        ))
    } else {
        Some(format!("[{}] {} {}", ts, upper, msg))
    }
}

pub fn format_access_log_line(
    method: &str,
    path: &str,
    status: i64,
    duration_ms: f64,
    bytes: u64,
    request_id: Option<&str>,
    remote_ip: &str,
) -> Option<String> {
    format_access_log_line_with(
        MIN_LEVEL.load(Ordering::Relaxed),
        JSON_MODE.load(Ordering::Relaxed),
        method,
        path,
        status,
        duration_ms,
        bytes,
        request_id,
        remote_ip,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn format_access_log_line_with(
    min_level: u8,
    json_mode: bool,
    method: &str,
    path: &str,
    status: i64,
    duration_ms: f64,
    bytes: u64,
    request_id: Option<&str>,
    remote_ip: &str,
) -> Option<String> {
    let level = if status >= 500 {
        LOG_ERROR
    } else if status >= 400 {
        LOG_WARN
    } else {
        LOG_INFO
    };
    if level < min_level {
        return None;
    }
    let ts = utc_iso_now();
    let (lower, upper) = match level {
        LOG_WARN => ("warn", "WARN "),
        LOG_ERROR => ("error", "ERROR"),
        _ => ("info", "INFO "),
    };
    let clean_dur = if duration_ms.is_finite() && duration_ms >= 0.0 {
        duration_ms
    } else {
        0.0
    };
    if json_mode {
        use std::fmt::Write;
        let mut out = String::with_capacity(160);
        let _ = write!(
            out,
            r#"{{"ts":"{}","level":"{}","type":"access","method":""#,
            ts, lower
        );
        push_json_escaped(&mut out, method);
        out.push_str(r#"","path":""#);
        push_json_escaped(&mut out, path);
        let _ = write!(
            out,
            r#"","status":{},"duration_ms":{:.2},"bytes":{}"#,
            status, clean_dur, bytes
        );
        if let Some(rid) = request_id {
            out.push_str(r#","request_id":""#);
            push_json_escaped(&mut out, rid);
            out.push('"');
        }
        out.push_str(r#","remote_ip":""#);
        push_json_escaped(&mut out, remote_ip);
        out.push_str(r#""}"#);
        Some(out)
    } else {
        use std::fmt::Write;
        let mut out = String::with_capacity(128);
        let _ = write!(out, "[{}] {} ", ts, upper);
        push_sanitized_text(&mut out, method);
        out.push(' ');
        push_sanitized_text(&mut out, path);
        let _ = write!(out, " status={} duration={:.2}ms bytes={}", status, clean_dur, bytes);
        if let Some(rid) = request_id {
            out.push_str(" req_id=");
            push_sanitized_text(&mut out, rid);
        }
        out.push_str(" remote_ip=");
        push_sanitized_text(&mut out, remote_ip);
        Some(out)
    }
}

pub fn emit_access_log(
    method: &str,
    path: &str,
    status: i64,
    duration_ms: f64,
    bytes: u64,
    request_id: Option<&str>,
    remote_ip: &str,
) {
    if let Some(line) =
        format_access_log_line(method, path, status, duration_ms, bytes, request_id, remote_ip)
    {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{}", line);
    }
}

pub fn emit_log(level: u8, msg: &str) {
    if let Some(line) = format_log_line(level, msg) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{}", line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_log_text_json_levels_and_sanitization() {
        let text = format_access_log_line_with(
            LOG_INFO,
            false,
            "GET",
            "/hello\r\nFAKE",
            200,
            1.25,
            42,
            Some("req-1"),
            "127.0.0.1",
        )
        .unwrap();
        assert!(text.contains("INFO  GET /hello  FAKE status=200 duration=1.25ms bytes=42 req_id=req-1 remote_ip=127.0.0.1"), "{text}");

        let json = format_access_log_line_with(
            LOG_INFO,
            true,
            "POST",
            "/x\"y\nz",
            429,
            0.5,
            17,
            Some("rid-9"),
            "10.0.0.1",
        )
        .unwrap();
        assert!(json.contains(r#""level":"warn","type":"access","method":"POST","path":"/x\"y\nz","status":429,"duration_ms":0.50,"bytes":17,"request_id":"rid-9","remote_ip":"10.0.0.1""#), "{json}");

        assert!(format_access_log_line_with(LOG_WARN, false, "GET", "/", 200, 1.0, 0, None, "-").is_none());
        let err = format_access_log_line_with(LOG_ERROR, true, "GET", "/boom", 500, 3.0, 9, None, "1.2.3.4").unwrap();
        assert!(err.contains(r#""level":"error""#));
    }
}
