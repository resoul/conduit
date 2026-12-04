#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::ws::{WsFrameDecoder, validate_ws_upgrade_headers};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let mode = data[0];
    let payload = &data[1..];
    let expect_masked = (mode & 1) != 0;
    let step = ((mode >> 1) as usize % 13) + 1;

    let mut dec = WsFrameDecoder::new(expect_masked, 65_536, 131_072);
    for chunk in payload.chunks(step) {
        dec.feed(chunk);
        while matches!(dec.next_frame(), Ok(Some(_))) {}
    }

    if let Ok(s) = std::str::from_utf8(payload) {
        let mut parts = s.split('\n');
        let method = parts.next().unwrap_or("GET");
        let up = parts.next();
        let conn = parts.next();
        let ver = parts.next();
        let key = parts.next();
        let origin = parts.next();
        let proto = parts.next();
        let _ = validate_ws_upgrade_headers(
            method,
            up,
            conn,
            ver,
            key,
            origin,
            proto,
            Some("https://example.com"),
            &["chat.v1".to_string(), "chat.v2".to_string()],
        );
    }
});
