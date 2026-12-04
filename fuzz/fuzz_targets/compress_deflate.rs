#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::compress::{gunzip, gzip_compress, inflate_deflate_http, inflate_raw};

const MAX_DECOMPRESS_BYTES: usize = 65_536;

fuzz_target!(|data: &[u8]| {
    let _ = inflate_raw(data, MAX_DECOMPRESS_BYTES);
    let _ = gunzip(data, MAX_DECOMPRESS_BYTES);
    let _ = inflate_deflate_http(data, MAX_DECOMPRESS_BYTES);

    let bounded = if data.len() > 8_192 {
        &data[..8_192]
    } else {
        data
    };
    let compressed = gzip_compress(bounded);
    let restored = gunzip(&compressed, bounded.len() + 64)
        .expect("gunzip must decode gzip_compress output");
    assert_eq!(restored.as_slice(), bounded);
});
