//! HTTP cookie, `application/x-www-form-urlencoded`, and `multipart/form-data` support.

use std::collections::HashMap;
use std::sync::Arc;

use crate::native::http::{is_valid_header_name, is_valid_header_value, make_http_error};
use crate::native::url::percent_decode;
use crate::vm::string::VmString;
use crate::vm::value::{
    ListStorage, MapKey, MapVal, Obj, OrderedMap, SCHEMA_HTTP_COOKIE, SCHEMA_HTTP_MULTIPART_FORM,
    SCHEMA_HTTP_RESPONSE, SCHEMA_HTTP_UPLOADED_FILE, StructData,
};

pub const DEFAULT_MULTIPART_MAX_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_MULTIPART_MAX_PARTS: usize = 64;
pub const MAX_FORM_FIELDS: usize = 1024;
const MAX_PART_HEADER_BYTES: usize = 16 * 1024;
const CLEAR_COOKIE_EXPIRES: &str = "Thu, 01 Jan 1970 00:00:00 GMT";

/// Builds a `Cookie` record with Conduit's secure-by-default attributes.
pub fn make_cookie_obj(name: &str, value: &str) -> Obj {
    let mut s = StructData::new(SCHEMA_HTTP_COOKIE, 3, 5);
    s.set_scalar(0, (-1i64) as u64);
    s.set_scalar(1, 1); // http_only = true
    s.set_scalar(2, 0); // secure = false
    s.set_obj(0, Obj::str(name));
    s.set_obj(1, Obj::str(value));
    s.set_obj(2, Obj::str("/"));
    s.set_obj(3, Obj::str(""));
    s.set_obj(4, Obj::str("Lax"));
    Obj::Record(Arc::new(s))
}

fn clone_cookie_record(cookie: &Obj) -> Result<StructData, String> {
    let Obj::Record(rec) = cookie else {
        return Err("Expected http.Cookie".to_string());
    };
    if rec.schema_id != SCHEMA_HTTP_COOKIE {
        return Err("Expected http.Cookie".to_string());
    }
    Ok((**rec).clone())
}

pub fn cookie_with_str(cookie: &Obj, obj_idx: usize, val: &str) -> Result<Obj, String> {
    let mut s = clone_cookie_record(cookie)?;
    s.set_obj(obj_idx, Obj::str(val));
    Ok(Obj::Record(Arc::new(s)))
}

pub fn cookie_with_bool(cookie: &Obj, scalar_idx: usize, val: bool) -> Result<Obj, String> {
    let mut s = clone_cookie_record(cookie)?;
    s.set_scalar(scalar_idx, u64::from(val));
    Ok(Obj::Record(Arc::new(s)))
}

pub fn cookie_with_max_age(cookie: &Obj, max_age: i64) -> Result<Obj, String> {
    let mut s = clone_cookie_record(cookie)?;
    s.set_scalar(0, max_age as u64);
    Ok(Obj::Record(Arc::new(s)))
}

#[inline]
fn is_valid_cookie_value(val: &str) -> bool {
    // RFC 6265 §4.1.1 cookie-octet: US-ASCII characters excluding CTLs, whitespace, DQUOTE, comma, semicolon, backslash.
    val.bytes().all(|b| {
        matches!(
            b,
            0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E
        )
    })
}

fn validate_cookie_name(name: &str) -> Result<(), Obj> {
    if !is_valid_header_name(name) {
        return Err(make_http_error(
            "invalid_cookie",
            format!("Invalid cookie name '{}'", name),
        ));
    }
    Ok(())
}

fn validate_cookie_path(path: &str) -> Result<(), Obj> {
    if !path.is_empty() && (!is_valid_header_value(path) || path.contains(';')) {
        return Err(make_http_error(
            "invalid_cookie",
            "Cookie path contains invalid characters",
        ));
    }
    Ok(())
}

fn normalize_same_site(raw: &str) -> Result<Option<&'static str>, Obj> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.eq_ignore_ascii_case("lax") {
        return Ok(Some("Lax"));
    }
    if raw.eq_ignore_ascii_case("strict") {
        return Ok(Some("Strict"));
    }
    if raw.eq_ignore_ascii_case("none") {
        return Ok(Some("None"));
    }
    Err(make_http_error(
        "invalid_cookie",
        format!(
            "Invalid SameSite value '{}'; expected \"Lax\", \"Strict\", \"None\", or \"\"",
            raw
        ),
    ))
}

/// Validates and serializes a `Cookie` record into a `Set-Cookie` header value.
pub fn format_set_cookie_header(cookie: &Obj) -> Result<Result<String, Obj>, String> {
    let Obj::Record(rec) = cookie else {
        return Err("Expected http.Cookie".to_string());
    };
    if rec.schema_id != SCHEMA_HTTP_COOKIE {
        return Err("Expected http.Cookie".to_string());
    }
    let max_age = rec.get_scalar(0) as i64;
    let http_only = rec.get_scalar(1) != 0;
    let secure = rec.get_scalar(2) != 0;
    let Obj::Str(name) = rec.get_obj(0) else {
        return Err("Invalid Cookie.name".to_string());
    };
    let Obj::Str(value) = rec.get_obj(1) else {
        return Err("Invalid Cookie.value".to_string());
    };
    let Obj::Str(path) = rec.get_obj(2) else {
        return Err("Invalid Cookie.path".to_string());
    };
    let Obj::Str(domain) = rec.get_obj(3) else {
        return Err("Invalid Cookie.domain".to_string());
    };
    let Obj::Str(same_site) = rec.get_obj(4) else {
        return Err("Invalid Cookie.same_site".to_string());
    };

    if let Err(err) = validate_cookie_name(name.as_str()) {
        return Ok(Err(err));
    }
    if !is_valid_cookie_value(value.as_str()) {
        return Ok(Err(make_http_error(
            "invalid_cookie",
            "Cookie value contains invalid characters",
        )));
    }
    if let Err(err) = validate_cookie_path(path.as_str()) {
        return Ok(Err(err));
    }
    let dom = domain.as_str();
    if !dom.is_empty()
        && (!is_valid_header_value(dom)
            || dom.contains(';')
            || dom.contains(',')
            || dom.contains(' '))
    {
        return Ok(Err(make_http_error(
            "invalid_cookie",
            "Cookie domain contains invalid characters",
        )));
    }
    let canonical_same_site = match normalize_same_site(same_site.as_str()) {
        Ok(ss) => ss,
        Err(err) => return Ok(Err(err)),
    };
    if canonical_same_site == Some("None") && !secure {
        return Ok(Err(make_http_error(
            "invalid_cookie",
            "SameSite=None cookies must set secure(true)",
        )));
    }

    let mut out = String::with_capacity(
        name.len() + value.len() + path.len() + domain.len() + 64,
    );
    out.push_str(name.as_str());
    out.push('=');
    out.push_str(value.as_str());
    if !path.is_empty() {
        out.push_str("; Path=");
        out.push_str(path.as_str());
    }
    if !dom.is_empty() {
        out.push_str("; Domain=");
        out.push_str(dom);
    }
    if max_age >= 0 {
        use std::fmt::Write as _;
        let _ = write!(out, "; Max-Age={}", max_age);
        if max_age == 0 {
            out.push_str("; Expires=");
            out.push_str(CLEAR_COOKIE_EXPIRES);
        }
    }
    if secure {
        out.push_str("; Secure");
    }
    if http_only {
        out.push_str("; HttpOnly");
    }
    if let Some(ss) = canonical_same_site {
        out.push_str("; SameSite=");
        out.push_str(ss);
    }
    Ok(Ok(out))
}

/// Formats an expired `Set-Cookie` header value to clear `name` for `path`.
pub fn format_clear_cookie_header(name: &str, path: &str) -> Result<String, Obj> {
    validate_cookie_name(name)?;
    validate_cookie_path(path)?;
    let eff_path = if path.is_empty() { "/" } else { path };
    Ok(format!(
        "{}=; Path={}; Max-Age=0; Expires={}; HttpOnly; SameSite=Lax",
        name, eff_path, CLEAR_COOKIE_EXPIRES
    ))
}

/// Clones a `Response` record and appends a `Set-Cookie` value into internal slot 2.
pub fn response_with_set_cookie(resp: &Obj, set_cookie_header: String) -> Result<Obj, String> {
    let Obj::Record(rec) = resp else {
        return Err("Expected http.Response".to_string());
    };
    if rec.schema_id != SCHEMA_HTTP_RESPONSE {
        return Err("Expected http.Response".to_string());
    }

    let has_stream_slot = rec.obj_len >= 4;
    let mut s = StructData::new(SCHEMA_HTTP_RESPONSE, 1, if has_stream_slot { 4 } else { 3 });
    s.set_scalar(0, rec.get_scalar(0));
    s.set_obj(0, rec.get_obj(0).clone());
    if has_stream_slot {
        s.set_obj(3, rec.get_obj(3).clone());
    }

    let mut cookies: Vec<Obj> = Vec::new();
    if rec.obj_len >= 3
        && let Obj::List(ListStorage::Obj(existing)) = rec.get_obj(2)
    {
        cookies.extend(existing.iter().cloned());
        s.set_obj(1, rec.get_obj(1).clone());
    } else if let Obj::Map(hdrs) = rec.get_obj(1) {
        let mut filtered = Vec::with_capacity(hdrs.entries.len());
        for (k, v) in hdrs.entries.iter() {
            if let (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs))) = (k, v)
                && ks.as_str().eq_ignore_ascii_case("set-cookie")
            {
                cookies.push(Obj::Str(Arc::clone(vs)));
                continue;
            }
            filtered.push((k.clone(), v.clone()));
        }
        s.set_obj(1, Obj::Map(Arc::new(OrderedMap::from_vec(filtered))));
    } else {
        s.set_obj(1, rec.get_obj(1).clone());
    }

    cookies.push(Obj::str(set_cookie_header));
    s.set_obj(2, Obj::List(ListStorage::Obj(Arc::new(cookies))));
    Ok(Obj::Record(Arc::new(s)))
}

#[inline]
pub(crate) fn find_header_str<'a>(headers: &'a OrderedMap, target_lower: &str) -> Option<&'a str> {
    if let Some(MapVal::Obj(Obj::Str(v))) = headers.get_str(target_lower) {
        return Some(v.as_str());
    }
    headers.entries.iter().find_map(|(k, v)| match (k, v) {
        (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs)))
            if ks.as_str().eq_ignore_ascii_case(target_lower) =>
        {
            Some(vs.as_str())
        }
        _ => None,
    })
}

fn parse_cookie_pair(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim_matches(|c: char| c == ' ' || c == '\t');
    let (k, v) = trimmed.split_once('=')?;
    let name = k.trim_matches(|c: char| c == ' ' || c == '\t');
    if name.is_empty() {
        return None;
    }
    let mut val = v.trim_matches(|c: char| c == ' ' || c == '\t');
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        val = &val[1..val.len() - 1];
    }
    Some((name, val))
}

fn parse_cookie_header_map(header_val: &str) -> Obj {
    let mut map = OrderedMap::new();
    for (k, v) in header_val.split(';').filter_map(parse_cookie_pair) {
        map.set(
            MapKey::Str(Arc::new(VmString::from(k))),
            MapVal::Obj(Obj::str(v)),
        );
    }
    Obj::Map(Arc::new(map))
}

fn lookup_cookie_in_header(header_val: &str, name: &str) -> Obj {
    let mut found = None;
    for (k, v) in header_val.split(';').filter_map(parse_cookie_pair) {
        if k == name {
            found = Some(v);
        }
    }
    found.map(Obj::str).unwrap_or(Obj::Empty)
}

pub fn parse_request_cookies_map(headers: &OrderedMap) -> Obj {
    match find_header_str(headers, "cookie") {
        Some(header_val) => parse_cookie_header_map(header_val),
        None => Obj::Map(Arc::new(OrderedMap::new())),
    }
}

pub fn lookup_request_cookie(headers: &OrderedMap, name: &str) -> Obj {
    match find_header_str(headers, "cookie") {
        Some(header_val) => lookup_cookie_in_header(header_val, name),
        None => Obj::Empty,
    }
}

pub(crate) fn parse_raw_request_cookies_map(headers: &[(Arc<VmString>, Vec<u8>)]) -> Obj {
    match crate::native::http::extract_raw_header_str(headers, "cookie") {
        Some(header_val) => parse_cookie_header_map(&header_val),
        None => Obj::Map(Arc::new(OrderedMap::new())),
    }
}

pub(crate) fn lookup_raw_request_cookie(headers: &[(Arc<VmString>, Vec<u8>)], name: &str) -> Obj {
    match crate::native::http::extract_raw_header_str(headers, "cookie") {
        Some(header_val) => lookup_cookie_in_header(&header_val, name),
        None => Obj::Empty,
    }
}

fn collect_response_cookie_pairs(resp_rec: &StructData) -> Vec<(&str, &str)> {
    let mut pairs = Vec::new();
    if resp_rec.obj_len >= 3
        && let Obj::List(ListStorage::Obj(items)) = resp_rec.get_obj(2)
    {
        for item in items.iter() {
            if let Obj::Str(s) = item
                && let Some(pair) = parse_cookie_pair(s.as_str().split(';').next().unwrap_or(""))
            {
                pairs.push(pair);
            }
        }
        return pairs;
    }
    if let Obj::Map(hdrs) = resp_rec.get_obj(1) {
        for (k, v) in hdrs.entries.iter() {
            if let (MapKey::Str(ks), MapVal::Obj(Obj::Str(vs))) = (k, v)
                && ks.as_str().eq_ignore_ascii_case("set-cookie")
                && let Some(pair) = parse_cookie_pair(vs.as_str().split(';').next().unwrap_or(""))
            {
                pairs.push(pair);
            }
        }
    }
    pairs
}

pub fn parse_response_cookies_map(resp_rec: &StructData) -> Obj {
    let pairs = collect_response_cookie_pairs(resp_rec);
    let mut map = OrderedMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        map.set(
            MapKey::Str(Arc::new(VmString::from(k))),
            MapVal::Obj(Obj::str(v)),
        );
    }
    Obj::Map(Arc::new(map))
}

pub fn lookup_response_cookie(resp_rec: &StructData, name: &str) -> Obj {
    let pairs = collect_response_cookie_pairs(resp_rec);
    let mut found = None;
    for (k, v) in pairs {
        if k == name {
            found = Some(v);
        }
    }
    found.map(Obj::str).unwrap_or(Obj::Empty)
}

pub(crate) fn request_body_slice<'a>(req_rec: &'a StructData) -> std::borrow::Cow<'a, [u8]> {
    match req_rec.get_obj(6) {
        Obj::Bytes(bytes) => std::borrow::Cow::Borrowed(bytes.as_slice()),
        _ => match req_rec.get_obj(2) {
            Obj::Str(s) => std::borrow::Cow::Borrowed(s.as_bytes()),
            _ => std::borrow::Cow::Borrowed(&[]),
        },
    }
}

pub fn extract_request_body_bytes(req_rec: &StructData) -> Vec<u8> {
    request_body_slice(req_rec).into_owned()
}

fn parse_urlencoded_pairs_with_ct(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<Vec<(String, String)>, Obj> {
    if let Some(ct) = content_type {
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Err(make_http_error(
                "invalid_content_type",
                format!(
                    "Expected Content-Type 'application/x-www-form-urlencoded', got '{}'",
                    media
                ),
            ));
        }
    }
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let body_str = std::str::from_utf8(body).map_err(|_| {
        make_http_error("invalid_form", "Form body is not valid UTF-8")
    })?;
    let mut out = Vec::new();
    for pair in body_str.split('&') {
        if out.len() >= MAX_FORM_FIELDS {
            return Err(make_http_error(
                "too_many_fields",
                format!("Form exceeds maximum of {} fields", MAX_FORM_FIELDS),
            ));
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => (pair, ""),
        };
        let key = percent_decode(raw_k, true)
            .map_err(|_| make_http_error("invalid_form", "Invalid percent-encoding in form key"))?;
        let val = percent_decode(raw_v, true).map_err(|_| {
            make_http_error("invalid_form", "Invalid percent-encoding in form value")
        })?;
        out.push((key, val));
    }
    Ok(out)
}

pub(crate) fn parse_urlencoded_form_ct(content_type: Option<&str>, body: &[u8]) -> Result<Obj, Obj> {
    let pairs = parse_urlencoded_pairs_with_ct(content_type, body)?;
    let mut map = OrderedMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        map.set(
            MapKey::Str(Arc::new(VmString::from(k))),
            MapVal::Obj(Obj::str(v)),
        );
    }
    Ok(Obj::Map(Arc::new(map)))
}

pub(crate) fn parse_urlencoded_form_all_ct(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<Obj, Obj> {
    let pairs = parse_urlencoded_pairs_with_ct(content_type, body)?;
    Ok(build_fields_all_map(pairs))
}

pub fn parse_urlencoded_form(headers: Option<&OrderedMap>, body: &[u8]) -> Result<Obj, Obj> {
    parse_urlencoded_form_ct(headers.and_then(|h| find_header_str(h, "content-type")), body)
}

pub fn parse_urlencoded_form_all(headers: Option<&OrderedMap>, body: &[u8]) -> Result<Obj, Obj> {
    parse_urlencoded_form_all_ct(headers.and_then(|h| find_header_str(h, "content-type")), body)
}

fn build_fields_all_map(pairs: Vec<(String, String)>) -> Obj {
    let mut grouped: Vec<(String, Vec<Obj>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (k, v) in pairs {
        if let Some(&pos) = index.get(&k) {
            grouped[pos].1.push(Obj::str(v));
        } else {
            let pos = grouped.len();
            index.insert(k.clone(), pos);
            grouped.push((k, vec![Obj::str(v)]));
        }
    }
    let mut map = OrderedMap::with_capacity(grouped.len());
    for (k, vals) in grouped {
        map.set(
            MapKey::Str(Arc::new(VmString::from(k))),
            MapVal::Obj(Obj::List(ListStorage::Obj(Arc::new(vals)))),
        );
    }
    Obj::Map(Arc::new(map))
}

/// Sanitizes an uploaded filename by stripping directory components, quotes, and control bytes.
pub fn sanitize_upload_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            let u = c as u32;
            u >= 0x20 && u != 0x7F && c != '"' && c != '\''
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn extract_multipart_boundary_ct(content_type: Option<&str>) -> Result<Vec<u8>, Obj> {
    let Some(ct) = content_type else {
        return Err(make_http_error(
            "invalid_content_type",
            "Missing Content-Type header for multipart/form-data",
        ));
    };
    let mut parts = ct.split(';');
    let media = parts.next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case("multipart/form-data") {
        return Err(make_http_error(
            "invalid_content_type",
            format!(
                "Expected Content-Type 'multipart/form-data', got '{}'",
                media
            ),
        ));
    }
    for param in parts {
        let trimmed = param.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let mut bval = v.trim();
        if bval.len() >= 2 && bval.starts_with('"') && bval.ends_with('"') {
            bval = &bval[1..bval.len() - 1];
        }
        let bytes = bval.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 70
            || bytes.iter().any(|&b| !(0x20..0x7F).contains(&b))
        {
            return Err(make_http_error(
                "invalid_content_type",
                "Invalid multipart boundary parameter",
            ));
        }
        return Ok(bytes.to_vec());
    }
    Err(make_http_error(
        "invalid_content_type",
        "Missing boundary parameter in Content-Type",
    ))
}

#[derive(PartialEq, Eq)]
enum DelimKind {
    NextPart,
    Closing,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_boundary_suffix(rest: &[u8]) -> Option<(DelimKind, usize)> {
    if rest.starts_with(b"--") {
        let mut consumed = 2;
        if rest.get(consumed..consumed + 2) == Some(b"\r\n") {
            consumed += 2;
        }
        return Some((DelimKind::Closing, consumed));
    }
    let mut ws = 0usize;
    while matches!(rest.get(ws), Some(b' ' | b'\t')) {
        ws += 1;
    }
    if rest.get(ws..ws + 2) == Some(b"\r\n") {
        return Some((DelimKind::NextPart, ws + 2));
    }
    None
}

fn parse_disp_params(raw_val: &str) -> Option<(String, Option<String>)> {
    let mut parts = raw_val.split(';');
    let disp_type = parts.next()?.trim();
    if !disp_type.eq_ignore_ascii_case("form-data") {
        return None;
    }
    let mut name: Option<String> = None;
    let mut filename: Option<String> = None;
    let remainder = raw_val[raw_val.find(';')? + 1..].trim();
    let mut cur = remainder;
    while !cur.is_empty() {
        cur = cur.trim_start_matches([';', ' ', '\t']);
        if cur.is_empty() {
            break;
        }
        let Some(eq_idx) = cur.find('=') else {
            break;
        };
        let key = cur[..eq_idx].trim();
        let after_eq = cur[eq_idx + 1..].trim_start();
        let (val, next_cur) = if let Some(inner) = after_eq.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = inner.char_indices();
            let mut end_idx = inner.len();
            let mut escaped = false;
            for (idx, ch) in &mut chars {
                if escaped {
                    out.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    end_idx = idx + 1;
                    break;
                } else {
                    out.push(ch);
                }
            }
            let tail = &inner[end_idx.min(inner.len())..];
            (out, tail)
        } else if let Some(semi) = after_eq.find(';') {
            (after_eq[..semi].trim().to_string(), &after_eq[semi + 1..])
        } else {
            (after_eq.trim().to_string(), "")
        };
        if key.eq_ignore_ascii_case("name") {
            name = Some(val);
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(val);
        }
        cur = next_cur;
    }
    Some((name?, filename))
}

fn make_uploaded_file_obj(name: String, filename: String, content_type: String, data: Vec<u8>) -> Obj {
    let size = data.len() as i64;
    let mut s = StructData::new(SCHEMA_HTTP_UPLOADED_FILE, 1, 4);
    s.set_scalar(0, size as u64);
    s.set_obj(0, Obj::str(name));
    s.set_obj(1, Obj::str(filename));
    s.set_obj(2, Obj::str(content_type));
    s.set_obj(3, Obj::Bytes(Arc::new(data)));
    Obj::Record(Arc::new(s))
}

/// Parses a `multipart/form-data` payload completely in memory without disk writes.
pub fn parse_multipart_form(
    headers: Option<&OrderedMap>,
    body: &[u8],
    max_bytes: usize,
    max_parts: usize,
) -> Result<Obj, Obj> {
    parse_multipart_form_ct(
        headers.and_then(|h| find_header_str(h, "content-type")),
        body,
        max_bytes,
        max_parts,
    )
}

pub(crate) fn parse_multipart_form_ct(
    content_type: Option<&str>,
    body: &[u8],
    max_bytes: usize,
    max_parts: usize,
) -> Result<Obj, Obj> {
    if max_bytes == 0 || max_parts == 0 {
        return Err(make_http_error(
            "invalid_multipart",
            "Multipart limits must be positive",
        ));
    }
    if body.len() > max_bytes {
        return Err(make_http_error(
            "payload_too_large",
            format!(
                "Multipart body {} bytes exceeds limit of {} bytes",
                body.len(),
                max_bytes
            ),
        ));
    }
    let boundary = extract_multipart_boundary_ct(content_type)?;
    let mut dash_boundary = Vec::with_capacity(2 + boundary.len());
    dash_boundary.extend_from_slice(b"--");
    dash_boundary.extend_from_slice(&boundary);

    let mut crlf_dash_boundary = Vec::with_capacity(2 + dash_boundary.len());
    crlf_dash_boundary.extend_from_slice(b"\r\n");
    crlf_dash_boundary.extend_from_slice(&dash_boundary);

    // Find opening boundary (at offset 0 or after CRLF preamble).
    let (mut cursor, initial_kind) = if body.starts_with(&dash_boundary)
        && let Some((kind, suffix_len)) = parse_boundary_suffix(&body[dash_boundary.len()..])
    {
        (dash_boundary.len() + suffix_len, kind)
    } else {
        let mut scan = 0usize;
        loop {
            let Some(rel) = find_bytes(&body[scan..], &crlf_dash_boundary) else {
                return Err(make_http_error(
                    "invalid_multipart",
                    "Missing opening multipart boundary",
                ));
            };
            let after = scan + rel + crlf_dash_boundary.len();
            if let Some((kind, suffix_len)) = parse_boundary_suffix(&body[after..]) {
                break (after + suffix_len, kind);
            }
            scan += rel + 2;
        }
    };

    let mut field_pairs: Vec<(String, String)> = Vec::new();
    let mut files: Vec<Obj> = Vec::new();
    let mut parts_count: usize = 0;

    if initial_kind == DelimKind::NextPart {
        loop {
            parts_count += 1;
            if parts_count > max_parts {
                return Err(make_http_error(
                    "too_many_parts",
                    format!("Multipart request exceeds max {} parts", max_parts),
                ));
            }
            let header_search_end = (cursor + MAX_PART_HEADER_BYTES).min(body.len());
            let Some(hdr_rel_end) = find_bytes(&body[cursor..header_search_end], b"\r\n\r\n")
            else {
                return Err(make_http_error(
                    "invalid_multipart",
                    "Malformed or overly large multipart part headers",
                ));
            };
            let hdr_bytes = &body[cursor..cursor + hdr_rel_end];
            let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| {
                make_http_error("invalid_multipart", "Multipart headers are not valid UTF-8")
            })?;

            let mut disp: Option<(String, Option<String>)> = None;
            let mut part_ct: Option<String> = None;
            for line in hdr_str.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    let k_trim = k.trim();
                    let v_trim = v.trim();
                    if k_trim.eq_ignore_ascii_case("content-disposition") {
                        disp = parse_disp_params(v_trim);
                    } else if k_trim.eq_ignore_ascii_case("content-type") {
                        part_ct = Some(v_trim.to_string());
                    }
                }
            }
            let Some((field_name, raw_filename)) = disp else {
                return Err(make_http_error(
                    "invalid_multipart",
                    "Multipart part missing valid Content-Disposition name",
                ));
            };

            let data_start = cursor + hdr_rel_end + 4;
            let mut scan = data_start;
            let (data_end, next_cursor, delim_kind) = loop {
                let Some(rel) = find_bytes(&body[scan..], &crlf_dash_boundary) else {
                    return Err(make_http_error(
                        "invalid_multipart",
                        "Truncated multipart body (missing closing boundary)",
                    ));
                };
                let delim_pos = scan + rel;
                let after_delim = delim_pos + crlf_dash_boundary.len();
                if let Some((kind, suffix_len)) = parse_boundary_suffix(&body[after_delim..]) {
                    break (delim_pos, after_delim + suffix_len, kind);
                }
                scan = delim_pos + 2;
            };

            let payload = &body[data_start..data_end];
            if let Some(raw_fn) = raw_filename {
                let filename = sanitize_upload_filename(&raw_fn);
                let ct = part_ct.unwrap_or_else(|| "application/octet-stream".to_string());
                files.push(make_uploaded_file_obj(
                    field_name,
                    filename,
                    ct,
                    payload.to_vec(),
                ));
            } else {
                let text = std::str::from_utf8(payload).map_err(|_| {
                    make_http_error("invalid_multipart", "Multipart text field is not valid UTF-8")
                })?;
                field_pairs.push((field_name, text.to_string()));
            }

            cursor = next_cursor;
            if delim_kind == DelimKind::Closing {
                break;
            }
        }
    }

    let mut fields_map = OrderedMap::with_capacity(field_pairs.len());
    for (k, v) in &field_pairs {
        fields_map.set(
            MapKey::Str(Arc::new(VmString::from(k.as_str()))),
            MapVal::Obj(Obj::str(v.as_str())),
        );
    }
    let fields_all_map = build_fields_all_map(field_pairs);

    let mut s = StructData::new(SCHEMA_HTTP_MULTIPART_FORM, 0, 3);
    s.set_obj(0, Obj::Map(Arc::new(fields_map)));
    s.set_obj(1, Obj::List(ListStorage::Obj(Arc::new(files))));
    s.set_obj(2, fields_all_map);
    Ok(Obj::Record(Arc::new(s)))
}

pub fn multipart_fields_all(form: &Obj, name: &str) -> Result<Obj, String> {
    let Obj::Record(rec) = form else {
        return Err("Expected http.MultipartForm".to_string());
    };
    if rec.schema_id != SCHEMA_HTTP_MULTIPART_FORM {
        return Err("Expected http.MultipartForm".to_string());
    }
    let Obj::Map(all_map) = rec.get_obj(2) else {
        return Ok(Obj::List(ListStorage::new_obj(0)));
    };
    if let Some(MapVal::Obj(list_obj)) = all_map.get_str(name) {
        return Ok(list_obj.clone());
    }
    Ok(Obj::List(ListStorage::new_obj(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(pairs: &[(&str, &str)]) -> OrderedMap {
        let mut m = OrderedMap::with_capacity(pairs.len());
        for (k, v) in pairs {
            m.set(
                MapKey::Str(Arc::new(VmString::from(*k))),
                MapVal::Obj(Obj::str(*v)),
            );
        }
        m
    }

    #[test]
    fn cookie_format_defaults_and_validation() {
        let c = make_cookie_obj("sid", "abc123");
        let hdr = format_set_cookie_header(&c).unwrap().unwrap();
        assert_eq!(hdr, "sid=abc123; Path=/; HttpOnly; SameSite=Lax");

        let cleared = format_clear_cookie_header("sid", "/app").unwrap();
        assert!(cleared.contains("sid=; Path=/app; Max-Age=0"));
        assert!(cleared.contains(CLEAR_COOKIE_EXPIRES));

        // SameSite=None without Secure must error cleanly.
        let none_insecure = cookie_with_str(&c, 4, "None").unwrap();
        let err = format_set_cookie_header(&none_insecure).unwrap().unwrap_err();
        assert!(matches!(err, Obj::Record(r) if matches!(r.get_obj(0), Obj::Str(k) if k.as_str() == "invalid_cookie")));

        let none_secure = cookie_with_bool(&none_insecure, 2, true).unwrap();
        let hdr2 = format_set_cookie_header(&none_secure).unwrap().unwrap();
        assert!(hdr2.contains("; Secure"));
        assert!(hdr2.contains("; SameSite=None"));
    }

    #[test]
    fn request_and_response_cookie_parsing() {
        let hdrs = headers_with(&[("cookie", "a=1; theme=\"dark\"; badpair; a=2")]);
        assert!(matches!(lookup_request_cookie(&hdrs, "theme"), Obj::Str(s) if s.as_str() == "dark"));
        assert!(matches!(lookup_request_cookie(&hdrs, "a"), Obj::Str(s) if s.as_str() == "2"));
        assert!(matches!(lookup_request_cookie(&hdrs, "missing"), Obj::Empty));

        let r0 = crate::native::http::make_response_obj(200, "ok", None);
        let r1 = response_with_set_cookie(&r0, "s=v1; Path=/; HttpOnly".to_string()).unwrap();
        let r2 = response_with_set_cookie(&r1, "prefs=compact; Path=/".to_string()).unwrap();
        let Obj::Record(rec) = &r2 else { unreachable!() };
        let Obj::List(ListStorage::Obj(items)) = rec.get_obj(2) else {
            panic!("expected set-cookie list");
        };
        assert_eq!(items.len(), 2);
        assert!(matches!(lookup_response_cookie(rec, "s"), Obj::Str(s) if s.as_str() == "v1"));
        assert!(matches!(lookup_response_cookie(rec, "prefs"), Obj::Str(s) if s.as_str() == "compact"));
    }

    #[test]
    fn urlencoded_form_and_repeated_keys() {
        let hdrs = headers_with(&[("content-type", "application/x-www-form-urlencoded; charset=utf-8")]);
        let body = b"name=Alice+Smith&tag=rust&tag=http&note=%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82";
        let Obj::Map(single) = parse_urlencoded_form(Some(&hdrs), body).unwrap() else {
            panic!("expected map");
        };
        assert!(matches!(single.get_str("name"), Some(MapVal::Obj(Obj::Str(s))) if s.as_str() == "Alice Smith"));
        assert!(matches!(single.get_str("note"), Some(MapVal::Obj(Obj::Str(s))) if s.as_str() == "привет"));

        let Obj::Map(all) = parse_urlencoded_form_all(Some(&hdrs), body).unwrap() else {
            panic!("expected map");
        };
        let Some(MapVal::Obj(Obj::List(ListStorage::Obj(tags)))) = all.get_str("tag") else {
            panic!("expected list");
        };
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn multipart_binary_and_filename_sanitization() {
        assert_eq!(sanitize_upload_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_upload_filename(r"C:\fakepath\avatar.png"), "avatar.png");
        assert_eq!(sanitize_upload_filename(".."), "");
        assert_eq!(sanitize_upload_filename("."), "");
        assert_eq!(sanitize_upload_filename("bad\r\n\"name\".bin"), "badname.bin");

        let hdrs = headers_with(&[(
            "content-type",
            "multipart/form-data; boundary=\"----WebKitBoundary123\"",
        )]);
        let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02--not-boundary\r\n\xff";
        let mut body = Vec::new();
        body.extend_from_slice(b"------WebKitBoundary123\r\n");
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"title\"\r\n\r\nHello\r\n");
        body.extend_from_slice(b"------WebKitBoundary123\r\n");
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"tag\"\r\n\r\na\r\n");
        body.extend_from_slice(b"------WebKitBoundary123\r\n");
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"tag\"\r\n\r\nb\r\n");
        body.extend_from_slice(b"------WebKitBoundary123\r\n");
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"avatar\"; filename=\"../../dir/pic.png\"\r\nContent-Type: image/png\r\n\r\n",
        );
        body.extend_from_slice(png_bytes);
        body.extend_from_slice(b"\r\n------WebKitBoundary123--\r\n");

        let form = parse_multipart_form(
            Some(&hdrs),
            &body,
            DEFAULT_MULTIPART_MAX_BYTES,
            DEFAULT_MULTIPART_MAX_PARTS,
        )
        .unwrap();
        let Obj::Record(rec) = &form else { unreachable!() };
        let Obj::Map(fields) = rec.get_obj(0) else { unreachable!() };
        assert!(matches!(fields.get_str("title"), Some(MapVal::Obj(Obj::Str(s))) if s.as_str() == "Hello"));
        let Obj::List(ListStorage::Obj(files)) = rec.get_obj(1) else { unreachable!() };
        assert_eq!(files.len(), 1);
        let Obj::Record(frec) = &files[0] else { unreachable!() };
        assert_eq!(frec.get_scalar(0) as usize, png_bytes.len());
        assert!(matches!(frec.get_obj(1), Obj::Str(s) if s.as_str() == "pic.png"));
        assert!(matches!(frec.get_obj(2), Obj::Str(s) if s.as_str() == "image/png"));
        assert!(matches!(frec.get_obj(3), Obj::Bytes(b) if b.as_slice() == png_bytes));
        let Obj::List(ListStorage::Obj(tags)) = multipart_fields_all(&form, "tag").unwrap() else {
            unreachable!()
        };
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn multipart_limits_and_fuzz_never_panics() {
        let hdrs = headers_with(&[("content-type", "multipart/form-data; boundary=abc")]);
        let payload = b"--abc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--abc\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--abc--\r\n";
        assert!(parse_multipart_form(Some(&hdrs), payload, 8, 64).is_err());
        assert!(parse_multipart_form(Some(&hdrs), payload, 1024, 1).is_err());

        // Deterministic PRNG fuzzing across cookie, urlencoded form, and multipart parsers.
        let mut seed: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u8 = || -> u8 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        let alphabet: &[u8] = b"ab=;&%\r\n\"\\/-+.xyz01 \t";
        for iter in 0..250usize {
            let len = (next_u8() as usize) % 160;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                buf.push(alphabet[(next_u8() as usize) % alphabet.len()]);
            }
            let as_lossy = String::from_utf8_lossy(&buf).into_owned();
            let req_hdrs = headers_with(&[
                ("cookie", &as_lossy),
                ("content-type", "multipart/form-data; boundary=xyz"),
            ]);
            let _ = parse_request_cookies_map(&req_hdrs);
            let _ = lookup_request_cookie(&req_hdrs, "a");
            let _ = parse_urlencoded_form(None, &buf);
            let _ = parse_urlencoded_form_all(None, &buf);
            let _ = parse_multipart_form(Some(&req_hdrs), &buf, 256, 8);
            let _ = sanitize_upload_filename(&as_lossy);
            if iter % 5 == 0 {
                let c = make_cookie_obj(&as_lossy, &as_lossy);
                let _ = format_set_cookie_header(&c);
            }
        }
    }
}
