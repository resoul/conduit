#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::http_forms::{
    parse_multipart_form, parse_request_cookies_map, parse_urlencoded_form,
    parse_urlencoded_form_all, sanitize_upload_filename,
};
use conduit::vm::value::{MapKey, MapVal, Obj, OrderedMap};

fn header_map(name: &str, value: &str) -> OrderedMap {
    let mut m = OrderedMap::with_capacity(1);
    if let Obj::Str(key) = Obj::str(name) {
        m.set(MapKey::Str(key), MapVal::Obj(Obj::str(value)));
    }
    m
}

fuzz_target!(|data: &[u8]| {
    let form_hdrs = header_map("content-type", "application/x-www-form-urlencoded");
    let _ = parse_urlencoded_form(Some(&form_hdrs), data);
    let _ = parse_urlencoded_form_all(Some(&form_hdrs), data);

    if let Some((ct_raw, body)) = data
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| (&data[..i], &data[i + 1..]))
        && let Ok(ct) = std::str::from_utf8(ct_raw)
    {
        let mp_hdrs = header_map("content-type", ct);
        let _ = parse_multipart_form(Some(&mp_hdrs), body, 65_536, 32);
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let cookie_hdrs = header_map("cookie", s);
        let _ = parse_request_cookies_map(&cookie_hdrs);
        let _ = sanitize_upload_filename(s);
    }
});
