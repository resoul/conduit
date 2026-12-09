#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::ir::bundle::decode_bundle;
use conduit::vm::{Permissions, Vm};

fuzz_target!(|data: &[u8]| {
    if let Ok((module, entry_fid, _)) = decode_bundle(data)
        && module.validate().is_ok()
    {
        let mut vm = Vm::with_permissions(Permissions::deny_all());
        let _ = vm.call_with_fuel(&module, entry_fid, &[], &[], 10_000);
    }
});
