#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::mail::fuzz_mail_wire;

fuzz_target!(|data: &[u8]| {
    fuzz_mail_wire(data);
});
