#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::grpc::{
    DEFAULT_MAX_MESSAGE_SIZE, MessageReader, parse_timeout, percent_decode,
    percent_encode_bounded,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let step = (data[0] as usize % 11) + 1;
    let mut reader = MessageReader::new(DEFAULT_MAX_MESSAGE_SIZE);
    for chunk in data[1..].chunks(step) {
        reader.push(chunk);
        while matches!(reader.next_message(), Ok(Some(_))) {}
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_timeout(s);
        let enc = percent_encode_bounded(s);
        let _ = percent_decode(&enc);
    }
});
