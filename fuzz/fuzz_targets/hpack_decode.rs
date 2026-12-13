#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::hpack::{HpackDecoder, huffman_decode};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let _ = huffman_decode(data);

    let mut dec = HpackDecoder::new(4096);
    for chunk in data.split(|&b| b == 0xff) {
        let _ = dec.decode(chunk);
    }
});
