use std::sync::{Arc, Mutex};

use crate::vm::Permissions;
use crate::vm::string::VmString;
use crate::vm::value::{MapKey, MapVal, Obj, OrderedMap, SCHEMA_ENV_ERROR, StructData};

static DOTENV_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvFieldKind {
    String,
    Int,
    Float,
    Bool,
}

#[derive(Debug, Clone)]
pub enum EnvDefault {
    Int(i64),
    Float(u64),
    Bool(bool),
    Str(String),
    Nil,
}

#[derive(Debug, Clone)]
pub struct EnvFieldPlan {
    pub env_name: String,
    pub kind: EnvFieldKind,
    pub is_optional: bool,
    pub is_scalar: bool,
    pub slot_idx: u16,
    pub default: Option<EnvDefault>,
}

#[derive(Debug, Clone)]
pub struct EnvLoadPlan {
    pub schema_id: u32,
    pub scalar_len: u16,
    pub obj_len: u16,
    pub fields: Box<[EnvFieldPlan]>,
}

pub fn make_env_error(name: impl Into<String>, message: impl Into<String>) -> Obj {
    let mut rec = StructData::new(SCHEMA_ENV_ERROR, 0, 2);
    rec.set_obj(0, Obj::str(name));
    rec.set_obj(1, Obj::str(message));
    Obj::Record(Arc::new(rec))
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Loads typed `@env` configuration using [`Permissions::allow_all`].
pub fn exec_env_load(plan: &EnvLoadPlan) -> Obj {
    exec_env_load_checked(plan, &Permissions::allow_all())
        .expect("allow_all permissions never fail env check")
}

/// Loads typed `@env` configuration after checking every field against `permissions`.
pub fn exec_env_load_checked(plan: &EnvLoadPlan, permissions: &Permissions) -> Result<Obj, String> {
    let mut rec = StructData::new(plan.schema_id, plan.scalar_len, plan.obj_len);

    for f in plan.fields.iter() {
        permissions.check_env(&f.env_name)?;
        let slot = f.slot_idx as usize;
        match std::env::var(&f.env_name) {
            Ok(raw) if !raw.is_empty() => {
                if f.is_optional {
                    let boxed = match f.kind {
                        EnvFieldKind::String => Obj::str(raw),
                        EnvFieldKind::Int => match raw.trim().parse::<i64>() {
                            Ok(v) => Obj::boxed_int(v),
                            Err(_) => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Int in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                        EnvFieldKind::Float => match raw.trim().parse::<f64>() {
                            Ok(v) if v.is_finite() => Obj::boxed_float(v.to_bits()),
                            _ => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Float in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                        EnvFieldKind::Bool => match parse_env_bool(&raw) {
                            Some(b) => Obj::boxed_bool(b),
                            None => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Bool in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                    };
                    rec.set_obj(slot, boxed);
                } else if f.is_scalar {
                    let scalar_val = match f.kind {
                        EnvFieldKind::Int => match raw.trim().parse::<i64>() {
                            Ok(v) => v as u64,
                            Err(_) => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Int in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                        EnvFieldKind::Float => match raw.trim().parse::<f64>() {
                            Ok(v) if v.is_finite() => v.to_bits(),
                            _ => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Float in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                        EnvFieldKind::Bool => match parse_env_bool(&raw) {
                            Some(b) => u64::from(b),
                            None => {
                                return Ok(make_env_error(
                                    &f.env_name,
                                    format!("Invalid Bool in '{}': '{}'", f.env_name, raw),
                                ));
                            }
                        },
                        EnvFieldKind::String => unreachable!(),
                    };
                    rec.set_scalar(slot, scalar_val);
                } else {
                    rec.set_obj(slot, Obj::str(raw));
                }
            }
            _ => {
                if let Some(def) = &f.default {
                    match def {
                        EnvDefault::Int(v) => {
                            if f.is_optional {
                                rec.set_obj(slot, Obj::boxed_int(*v));
                            } else {
                                rec.set_scalar(slot, *v as u64);
                            }
                        }
                        EnvDefault::Float(bits) => {
                            if f.is_optional {
                                rec.set_obj(slot, Obj::boxed_float(*bits));
                            } else {
                                rec.set_scalar(slot, *bits);
                            }
                        }
                        EnvDefault::Bool(b) => {
                            if f.is_optional {
                                rec.set_obj(slot, Obj::boxed_bool(*b));
                            } else {
                                rec.set_scalar(slot, u64::from(*b));
                            }
                        }
                        EnvDefault::Str(s) => {
                            rec.set_obj(slot, Obj::str(s.clone()));
                        }
                        EnvDefault::Nil => {
                            rec.set_obj(slot, Obj::Empty);
                        }
                    }
                } else if f.is_optional {
                    rec.set_obj(slot, Obj::Empty);
                } else {
                    return Ok(make_env_error(
                        &f.env_name,
                        format!("Missing required environment variable '{}'", f.env_name),
                    ));
                }
            }
        }
    }

    Ok(Obj::Record(Arc::new(rec)))
}

/// Generates a `.env.example` template from all `config` blocks and structs with `@env` fields.
pub fn generate_env_example(checked: &crate::frontend::check::CheckedProgram) -> Result<String, String> {
    use crate::frontend::ast::{ExprKind, UnaryOp};
    use crate::frontend::types::Type;

    let mut sections = Vec::new();
    for st in &checked.structs {
        let env_fields: Vec<_> = st.fields.iter().filter(|f| f.env_name.is_some()).collect();
        if env_fields.is_empty() {
            continue;
        }
        let clean_name = st.name.rsplit("::").next().unwrap_or(&st.name);
        let mut lines = vec![format!("# {}", clean_name)];
        for f in env_fields {
            let var = f.env_name.as_deref().unwrap_or_default();
            let is_opt = matches!(f.ty, Type::Optional(_));
            let default_str = f.default.as_ref().and_then(|e| match &e.kind {
                ExprKind::Int(v) => Some(v.to_string()),
                ExprKind::Float(v) => Some(v.to_string()),
                ExprKind::Bool(v) => Some(v.to_string()),
                ExprKind::String(s) => {
                    if s.contains([' ', '#', '\t']) || s.is_empty() {
                        Some(format!("\"{}\"", s.replace('"', "\\\"")))
                    } else {
                        Some(s.clone())
                    }
                }
                ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr,
                } => match &expr.kind {
                    ExprKind::Int(v) => Some(format!("-{v}")),
                    ExprKind::Float(v) => Some(format!("-{v}")),
                    _ => None,
                },
                _ => None,
            });
            match default_str {
                Some(def) => lines.push(format!("{var}={def} # {}, default: {def}", f.ty)),
                None if is_opt => lines.push(format!("# {var}= # optional ({})", f.ty)),
                None => lines.push(format!("{var}= # required ({})", f.ty)),
            }
        }
        sections.push(lines.join("\n"));
    }

    if sections.is_empty() {
        return Err("No config blocks or structs with @env annotations found".to_string());
    }
    Ok(sections.join("\n\n"))
}

fn strip_unquoted_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &raw[..i];
        }
    }
    raw
}

fn parse_quoted_value(rest: &str, quote: char) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = rest.char_indices();
    let mut closed = false;
    let mut close_byte = rest.len();
    let mut escaped = false;

    for (idx, ch) in &mut chars {
        if quote == '"' {
            if escaped {
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed = true;
                close_byte = idx + 1;
                break;
            } else {
                out.push(ch);
            }
        } else if ch == '\'' {
            closed = true;
            close_byte = idx + 1;
            break;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        return Err("Trailing backslash in double-quoted value".to_string());
    }
    if !closed {
        return Err(format!("Unterminated {} quote in .env value", quote));
    }
    let tail = rest[close_byte..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(format!("Unexpected trailing characters '{}' after quoted value", tail));
    }
    Ok(out)
}

/// Parses `.env` file contents into `(KEY, VALUE)` pairs.
pub fn parse_dotenv(content: &str) -> Result<Vec<(String, String)>, (usize, String)> {
    let text = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut pairs = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = if let Some(after) = trimmed.strip_prefix("export")
            && after.chars().next().is_some_and(|c| c == ' ' || c == '\t')
        {
            after.trim_start()
        } else {
            trimmed
        };
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err((line_no, "Expected KEY=VALUE entry".to_string()));
        };
        let key = raw_key.trim();
        if key.is_empty()
            || key.bytes().any(|b| b == b'\0' || b.is_ascii_whitespace() || b == b'=')
        {
            return Err((line_no, format!("Invalid environment key '{}'", key)));
        }
        let val_start = raw_val.trim_start();
        let value = if let Some(inner) = val_start.strip_prefix('"') {
            parse_quoted_value(inner, '"').map_err(|m| (line_no, m))?
        } else if let Some(inner) = val_start.strip_prefix('\'') {
            parse_quoted_value(inner, '\'').map_err(|m| (line_no, m))?
        } else {
            strip_unquoted_comment(val_start).trim_end().to_string()
        };
        if value.contains('\0') {
            return Err((line_no, format!("NUL byte not permitted in value for '{}'", key)));
        }
        pairs.push((key.to_string(), value));
    }
    Ok(pairs)
}

/// Loads `.env` entries after checking read permission, applying them to the process environment.
pub fn exec_load_dotenv_checked(
    path: &str,
    override_existing: bool,
    permissions: &Permissions,
) -> Result<Obj, String> {
    permissions.check_read(path)?;
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            return Ok(make_env_error(
                path,
                format!("Failed to read '{}': {}", path, e),
            ));
        }
    };
    let pairs = match parse_dotenv(&content) {
        Ok(p) => p,
        Err((line, msg)) => {
            return Ok(make_env_error(
                path,
                format!("{}:{}: {}", path, line, msg),
            ));
        }
    };
    let _guard = DOTENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut map = OrderedMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        if override_existing || std::env::var_os(&k).is_none() {
            // SAFETY: Process env mutation is serialized across Conduit threads under `DOTENV_LOCK`
            // and both `k` and `v` are validated to be free of `'='` (in `k`) and NUL bytes.
            unsafe {
                std::env::set_var(&k, &v);
            }
        }
        map.set(
            MapKey::Str(Arc::new(VmString::from(k))),
            MapVal::Obj(Obj::str(v)),
        );
    }
    Ok(Obj::Map(Arc::new(map)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_parsing_quotes_comments_and_override_policy() {
        let raw = "\u{FEFF}\n# header\nPLAIN=hello # inline comment\nexport QUOTED=\"line1\\nline2\\t\\\"ok\\\"\"\nSINGLE='keep \\n literal # hash'\nEMPTY=\n";
        let pairs = parse_dotenv(raw).unwrap();
        assert_eq!(
            pairs,
            vec![
                ("PLAIN".to_string(), "hello".to_string()),
                ("QUOTED".to_string(), "line1\nline2\t\"ok\"".to_string()),
                ("SINGLE".to_string(), "keep \\n literal # hash".to_string()),
                ("EMPTY".to_string(), String::new()),
            ]
        );
        assert!(parse_dotenv("BAD_LINE_WITHOUT_EQ").is_err());
        assert!(parse_dotenv("UNCLOSED=\"abc").is_err());

        let tmp = std::env::temp_dir().join(format!("conduit_dotenv_test_{}.env", std::process::id()));
        std::fs::write(&tmp, "CDT_DOTENV_K1=from_file\nCDT_DOTENV_K2=\"v2\"\n").unwrap();
        let path_str = tmp.to_str().unwrap();

        {
            let _g = DOTENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            // SAFETY: Protected by `DOTENV_LOCK` in unit test.
            unsafe {
                std::env::set_var("CDT_DOTENV_K1", "preexisting");
                std::env::remove_var("CDT_DOTENV_K2");
            }
        }

        let res1 = exec_load_dotenv_checked(path_str, false, &Permissions::allow_all()).unwrap();
        assert!(matches!(res1, Obj::Map(_)));
        assert_eq!(std::env::var("CDT_DOTENV_K1").unwrap(), "preexisting");
        assert_eq!(std::env::var("CDT_DOTENV_K2").unwrap(), "v2");

        let _res2 = exec_load_dotenv_checked(path_str, true, &Permissions::allow_all()).unwrap();
        assert_eq!(std::env::var("CDT_DOTENV_K1").unwrap(), "from_file");
        std::fs::remove_file(&tmp).unwrap();
    }
}
