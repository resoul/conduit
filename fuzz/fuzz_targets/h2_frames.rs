#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::http2::{DEFAULT_MAX_FRAME_SIZE, FrameReader};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let need_preface = (data[0] & 1) != 0;
    let payload = &data[1..];
    let step = ((data[0] >> 1) as usize % 17) + 1;

    let mut reader = FrameReader::new(need_preface, Vec::new(), DEFAULT_MAX_FRAME_SIZE);
    for chunk in payload.chunks(step) {
        reader.feed(chunk);
        while matches!(reader.try_parse(), Ok(Some(_))) {}
    }
});
