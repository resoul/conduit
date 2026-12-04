#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use conduit::native::json_decode::decode_json_with_plan;
use conduit::native::{JsonDecodePlan, JsonType};

fn plans() -> &'static (JsonDecodePlan, JsonDecodePlan, JsonDecodePlan) {
    static PLANS: OnceLock<(JsonDecodePlan, JsonDecodePlan, JsonDecodePlan)> = OnceLock::new();
    PLANS.get_or_init(|| {
        let map_opt_str = JsonDecodePlan::compile(
            &JsonType::Map(Box::new(JsonType::Optional(Box::new(JsonType::String)))),
            &[],
        );
        let list_int = JsonDecodePlan::compile(&JsonType::List(Box::new(JsonType::Int)), &[]);
        let map_list_float = JsonDecodePlan::compile(
            &JsonType::Map(Box::new(JsonType::List(Box::new(JsonType::Float)))),
            &[],
        );
        (map_opt_str, list_int, map_list_float)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let (p1, p2, p3) = plans();
    let _ = decode_json_with_plan(raw, p1);
    let _ = decode_json_with_plan(raw, p2);
    let _ = decode_json_with_plan(raw, p3);
});
