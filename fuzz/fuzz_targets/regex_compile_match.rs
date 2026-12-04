#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::regex::compile_regex;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let (pattern, raw_text) = match s.find('\0') {
        Some(idx) => (&s[..idx], &s[idx + 1..]),
        None => {
            let mid = s.floor_char_boundary(s.len() / 2);
            (&s[..mid], &s[mid..])
        }
    };
    let text = if raw_text.len() > 4_096 {
        let end = raw_text.floor_char_boundary(4_096);
        &raw_text[..end]
    } else {
        raw_text
    };

    if let Ok(re) = compile_regex(pattern) {
        let _ = re.is_match(text);
        let _ = re.find(text);
        let _ = re.find_all(text);
        let _ = re.captures(text);
        let _ = re.split(text);
    }
});
