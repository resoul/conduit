#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::ir::bundle::decode_bundle;

fuzz_target!(|data: &[u8]| {
    if let Ok((module, _, _)) = decode_bundle(data) {
        let _ = module.validate();
    }
});
