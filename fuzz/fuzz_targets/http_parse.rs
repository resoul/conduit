#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::http::{
    fuzz_http_response, parse_http_date, parse_http_head, parse_pattern, parse_single_byte_range,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_http_head(data);
    fuzz_http_response(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_pattern(s);
        let _ = parse_http_date(s);
        let _ = parse_single_byte_range(s, 1024);
    }
});
