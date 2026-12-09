#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::frontend::{check_source, parse_source};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_source(src);
    let _ = check_source(src);
});
