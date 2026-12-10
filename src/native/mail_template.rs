use crate::vm::value::{MapKey, MapVal, Obj, OrderedMap};

/// Render a small named-placeholder template. Values are looked up directly from a Conduit map
/// so the mail module never opens files or bypasses the filesystem sandbox.
pub fn render(template: &str, values: &OrderedMap, html: bool) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\\{{") {
            out.push_str("{{");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"{{") {
            let start = i;
            let body_start = i + 2;
            let Some(rel_end) = template[body_start..].find("}}") else {
                return Err(format!("Unclosed placeholder at byte {}", start));
            };
            let end = body_start + rel_end;
            let name = &template[body_start..end];
            if !valid_name(name) {
                return Err(format!("Invalid placeholder name at byte {}", start));
            }
            let value = values
                .entries()
                .iter()
                .find_map(|(key, val)| match (key, val) {
                    (MapKey::Str(k), MapVal::Obj(v)) if k.as_str() == name => match v.resolved() {
                        Obj::Str(s) => Some(s.as_str()),
                        _ => None,
                    },
                    _ => None,
                })
                .ok_or_else(|| {
                    format!(
                        "Unknown or non-string template value '{}' at byte {}",
                        name, start
                    )
                })?;
            if html {
                escape_html_into(value, &mut out);
            } else {
                out.push_str(value);
            }
            i = end + 2;
            continue;
        }
        let Some(ch) = template[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_'))
}

fn escape_html_into(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}
