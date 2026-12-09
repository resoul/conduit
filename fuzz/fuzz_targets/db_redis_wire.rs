#![no_main]

use std::io::{BufReader, Cursor};

use libfuzzer_sys::fuzz_target;

use conduit::native::mysql::fuzz_mysql_wire;
use conduit::native::pg::fuzz_pg_wire;
use conduit::native::redis::{parse_redis_url, read_resp};

fuzz_target!(|data: &[u8]| {
    fuzz_pg_wire(data);
    fuzz_mysql_wire(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_redis_url(s);
    }
    let mut reader = BufReader::new(Cursor::new(data));
    let _ = read_resp(&mut reader, 0);
});
