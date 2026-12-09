#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;

use conduit::native::csv::{parse_csv_objs, parse_csv_records_objs};
use conduit::native::jwt::{b64url_decode, jwt_verify, validate_jwt_json_object};
use conduit::native::url::{decode_query_str, percent_decode, url_parse};
use conduit::native::{JsonDecodePlan, JsonType};
use conduit::vm::string::VmString;

fn jwt_plan() -> &'static JsonDecodePlan {
    static PLAN: OnceLock<JsonDecodePlan> = OnceLock::new();
    PLAN.get_or_init(|| {
        JsonDecodePlan::compile(
            &JsonType::Map(Box::new(JsonType::Optional(Box::new(JsonType::String)))),
            &[],
        )
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let _ = b64url_decode(raw);
    let _ = validate_jwt_json_object(raw);
    let _ = jwt_verify("HS256", raw, "super_secret_hmac_key_for_fuzzing_32", 0, false, None, None, jwt_plan());

    let vm_s = Arc::new(VmString::from(raw));
    let _ = url_parse(&vm_s);
    let _ = percent_decode(raw, true);
    let _ = decode_query_str(&vm_s);

    let _ = parse_csv_objs(&vm_s, ",");
    let _ = parse_csv_records_objs(&vm_s);
});
