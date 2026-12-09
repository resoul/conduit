use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::native::path::path_safe_join;
use crate::native::tls::crypto::sha2::Sha256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub entry: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepSpec {
    pub path: Option<String>,
    pub git: Option<String>,
    pub rev: Option<String>,
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub package: PackageMeta,
    pub dependencies: BTreeMap<String, DepSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    pub name: String,
    pub source: String,
    pub checksum: String,
    pub entry: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32,
    pub packages: BTreeMap<String, LockEntry>,
}

pub fn validate_pkg_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!("Invalid package name '{}': expected 1..64 characters", name));
    }
    if name.starts_with("cdt.") || matches!(name, "conduit" | "std" | "core") {
        return Err(format!("Reserved package name '{}'", name));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "Invalid package name '{}': must start with an ASCII letter or digit",
            name
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(format!(
            "Invalid package name '{}': use lowercase ASCII letters, digits, '-' or '_'",
            name
        ));
    }
    Ok(())
}

fn sanitize_pkg_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == '-' || lc == '_' {
                lc
            } else {
                '-'
            }
        })
        .collect();
    while out.starts_with(|c: char| !c.is_ascii_alphanumeric()) {
        out.remove(0);
    }
    if out.is_empty() || matches!(out.as_str(), "conduit" | "std" | "core") {
        "conduit-app".to_string()
    } else {
        out.truncate(64);
        out
    }
}

pub fn find_manifest_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if cur.join("conduit.toml").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn unquote_toml_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Err(format!("Expected quoted TOML string, got '{}'", trimmed));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!("Unsupported escape '\\{}' in TOML string", other));
                }
                None => return Err("Unterminated escape in TOML string".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn split_kv(line: &str) -> Result<(&str, &str), String> {
    let (k, v) = line
        .split_once('=')
        .ok_or_else(|| format!("Invalid TOML key-value line '{}'", line))?;
    let key = k.trim();
    if key.is_empty() {
        return Err(format!("Empty key in TOML line '{}'", line));
    }
    Ok((key, v.trim()))
}

fn split_inline_table_pairs(raw: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err(format!("Expected inline table '{{ ... }}', got '{}'", trimmed));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == ',' {
            items.push(inner[start..idx].trim());
            start = idx + 1;
        }
    }
    if in_str {
        return Err("Unterminated string inside inline table".to_string());
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    let mut out = Vec::with_capacity(items.len());
    for pair in items {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = split_kv(pair)?;
        out.push((k.to_string(), unquote_toml_str(v)?));
    }
    Ok(out)
}

pub fn parse_manifest(src: &str) -> Result<Manifest, String> {
    let mut section = String::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut entry: Option<String> = None;
    let mut deps: BTreeMap<String, DepSpec> = BTreeMap::new();

    for (line_idx, raw_line) in src.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if section != "package" && section != "dependencies" {
                return Err(format!(
                    "conduit.toml line {}: unsupported section '[{}]'",
                    line_idx + 1,
                    section
                ));
            }
            continue;
        }
        let (k, v) = split_kv(line).map_err(|e| format!("conduit.toml line {}: {}", line_idx + 1, e))?;
        match section.as_str() {
            "package" => match k {
                "name" => name = Some(unquote_toml_str(v)?),
                "version" => version = Some(unquote_toml_str(v)?),
                "entry" => entry = Some(unquote_toml_str(v)?),
                other => {
                    return Err(format!(
                        "conduit.toml line {}: unknown [package] key '{}'",
                        line_idx + 1,
                        other
                    ));
                }
            },
            "dependencies" => {
                validate_pkg_name(k)?;
                if deps.contains_key(k) {
                    return Err(format!("Duplicate dependency '{}' in conduit.toml", k));
                }
                let pairs = split_inline_table_pairs(v)
                    .map_err(|e| format!("conduit.toml line {}: {}", line_idx + 1, e))?;
                let mut spec = DepSpec {
                    path: None,
                    git: None,
                    rev: None,
                    tag: None,
                };
                for (dk, dv) in pairs {
                    match dk.as_str() {
                        "path" => spec.path = Some(dv),
                        "git" => spec.git = Some(dv),
                        "rev" => spec.rev = Some(dv),
                        "tag" => spec.tag = Some(dv),
                        other => {
                            return Err(format!(
                                "conduit.toml line {}: unknown dependency key '{}' for '{}'",
                                line_idx + 1,
                                other,
                                k
                            ));
                        }
                    }
                }
                if spec.path.is_some() == spec.git.is_some() {
                    return Err(format!(
                        "Dependency '{}' must specify exactly one of 'path' or 'git'",
                        k
                    ));
                }
                deps.insert(k.to_string(), spec);
            }
            "" => {
                return Err(format!(
                    "conduit.toml line {}: key '{}' appears outside any section",
                    line_idx + 1,
                    k
                ));
            }
            other => {
                return Err(format!("conduit.toml: unsupported section '{}'", other));
            }
        }
    }

    let pkg_name = name.ok_or_else(|| "conduit.toml missing [package].name".to_string())?;
    validate_pkg_name(&pkg_name)?;
    Ok(Manifest {
        package: PackageMeta {
            name: pkg_name,
            version: version.unwrap_or_else(|| "0.1.0".to_string()),
            entry: entry.unwrap_or_else(|| "src/main.cdt".to_string()),
        },
        dependencies: deps,
    })
}

pub fn format_manifest(m: &Manifest) -> String {
    let mut out = String::new();
    out.push_str("[package]\n");
    out.push_str(&format!("name = {}\n", escape_toml_str(&m.package.name)));
    out.push_str(&format!("version = {}\n", escape_toml_str(&m.package.version)));
    out.push_str(&format!("entry = {}\n", escape_toml_str(&m.package.entry)));
    out.push_str("\n[dependencies]\n");
    for (name, dep) in &m.dependencies {
        let mut fields = Vec::new();
        if let Some(p) = &dep.path {
            fields.push(format!("path = {}", escape_toml_str(p)));
        }
        if let Some(g) = &dep.git {
            fields.push(format!("git = {}", escape_toml_str(g)));
        }
        if let Some(r) = &dep.rev {
            fields.push(format!("rev = {}", escape_toml_str(r)));
        }
        if let Some(t) = &dep.tag {
            fields.push(format!("tag = {}", escape_toml_str(t)));
        }
        out.push_str(&format!("{} = {{ {} }}\n", name, fields.join(", ")));
    }
    out
}

#[derive(Default)]
struct PartialLockEntry {
    name: Option<String>,
    source: Option<String>,
    checksum: Option<String>,
    entry: Option<String>,
}

pub fn parse_lockfile(src: &str) -> Result<Lockfile, String> {
    let mut version: Option<u32> = None;
    let mut packages = BTreeMap::new();
    let mut current: Option<PartialLockEntry> = None;

    let flush = |cur: Option<PartialLockEntry>,
                 pkgs: &mut BTreeMap<String, LockEntry>|
     -> Result<(), String> {
        let Some(entry_buf) = cur else {
            return Ok(());
        };
        let n = entry_buf
            .name
            .ok_or_else(|| "conduit.lock [[package]] entry missing name".to_string())?;
        let s = entry_buf
            .source
            .ok_or_else(|| format!("conduit.lock '{}' missing source", n))?;
        let c = entry_buf
            .checksum
            .ok_or_else(|| format!("conduit.lock '{}' missing checksum", n))?;
        let e = entry_buf
            .entry
            .ok_or_else(|| format!("conduit.lock '{}' missing entry", n))?;
        if pkgs
            .insert(
                n.clone(),
                LockEntry {
                    name: n,
                    source: s,
                    checksum: c,
                    entry: e,
                },
            )
            .is_some()
        {
            return Err("Duplicate package entry in conduit.lock".to_string());
        }
        Ok(())
    };

    for (line_idx, raw_line) in src.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            flush(current.take(), &mut packages)?;
            current = Some(PartialLockEntry::default());
            continue;
        }
        let (k, v) = split_kv(line).map_err(|e| format!("conduit.lock line {}: {}", line_idx + 1, e))?;
        if let Some(ref mut cur) = current {
            match k {
                "name" => cur.name = Some(unquote_toml_str(v)?),
                "source" => cur.source = Some(unquote_toml_str(v)?),
                "checksum" => cur.checksum = Some(unquote_toml_str(v)?),
                "entry" => cur.entry = Some(unquote_toml_str(v)?),
                other => {
                    return Err(format!(
                        "conduit.lock line {}: unknown package field '{}'",
                        line_idx + 1,
                        other
                    ));
                }
            }
        } else if k == "version" {
            let parsed: u32 = v
                .parse()
                .map_err(|_| format!("conduit.lock line {}: invalid version '{}'", line_idx + 1, v))?;
            if parsed != 1 {
                return Err(format!("Unsupported conduit.lock version {}", parsed));
            }
            version = Some(parsed);
        } else {
            return Err(format!(
                "conduit.lock line {}: unexpected top-level key '{}'",
                line_idx + 1,
                k
            ));
        }
    }
    flush(current.take(), &mut packages)?;
    Ok(Lockfile {
        version: version.unwrap_or(1),
        packages,
    })
}

pub fn format_lockfile(lock: &Lockfile) -> String {
    let mut out = format!("# Managed by conduit — do not edit manually\nversion = {}\n", lock.version);
    for entry in lock.packages.values() {
        out.push_str("\n[[package]]\n");
        out.push_str(&format!("name = {}\n", escape_toml_str(&entry.name)));
        out.push_str(&format!("source = {}\n", escape_toml_str(&entry.source)));
        out.push_str(&format!("checksum = {}\n", escape_toml_str(&entry.checksum)));
        out.push_str(&format!("entry = {}\n", escape_toml_str(&entry.entry)));
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn compute_package_checksum(pkg_dir: &Path) -> Result<String, String> {
    if !pkg_dir.is_dir() {
        return Err(format!("Package directory '{}' does not exist", pkg_dir.display()));
    }
    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_pkg_hash_files(pkg_dir, pkg_dir, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    for (rel, full) in rel_files {
        let content = fs::read(&full)
            .map_err(|e| format!("Failed to read '{}' for checksum: {}", full.display(), e))?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(content.len() as u64).to_le_bytes());
        hasher.update(&content);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn collect_pkg_hash_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read '{}': {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Directory entry error: {}", e))?;
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, ".git" | ".conduit" | "target" | "node_modules" | "dist") {
                continue;
            }
            collect_pkg_hash_files(root, &p, out)?;
        } else if name == "conduit.toml" || p.extension().and_then(|e| e.to_str()) == Some("cdt") {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| format!("Path strip error: {}", e))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

fn safe_join_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let root_str = root.to_str()?;
    match path_safe_join(root_str, rel) {
        crate::vm::value::Obj::Str(s) => Some(PathBuf::from(s.as_str())),
        _ => None,
    }
}

fn locked_git_rev(source: &str) -> Option<&str> {
    let rest = source.strip_prefix("git:")?;
    let (_, rev) = rest.split_once('#')?;
    (!rev.is_empty()).then_some(rev)
}

fn resolve_dep_dir(
    manifest_dir: &Path,
    pkg_name: &str,
    dep: &DepSpec,
    refresh_git: bool,
    locked_rev: Option<&str>,
) -> Result<(PathBuf, String), String> {
    if let Some(raw_path) = &dep.path {
        let p = Path::new(raw_path);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            manifest_dir.join(p)
        };
        let canon = joined.canonicalize().map_err(|e| {
            format!(
                "Dependency '{}' path '{}' cannot be resolved: {}",
                pkg_name,
                joined.display(),
                e
            )
        })?;
        if !canon.is_dir() {
            return Err(format!(
                "Dependency '{}' path '{}' is not a directory",
                pkg_name,
                canon.display()
            ));
        }
        return Ok((canon, format!("path:{}", raw_path)));
    }

    let git_url = dep
        .git
        .as_deref()
        .ok_or_else(|| format!("Dependency '{}' has neither 'path' nor 'git'", pkg_name))?;
    let pkg_cache_dir = manifest_dir.join(".conduit").join("packages").join(pkg_name);
    if refresh_git || !pkg_cache_dir.exists() {
        if pkg_cache_dir.exists() {
            fs::remove_dir_all(&pkg_cache_dir).map_err(|e| {
                format!(
                    "Failed to clean cached git package '{}': {}",
                    pkg_cache_dir.display(),
                    e
                )
            })?;
        }
        if let Some(parent) = pkg_cache_dir.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create package cache '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
        let target_ref = locked_rev.or(dep.rev.as_deref()).or(dep.tag.as_deref());
        let mut clone_cmd = Command::new("git");
        clone_cmd.arg("clone");
        if target_ref.is_none() {
            clone_cmd.arg("--depth").arg("1");
        }
        clone_cmd.arg(git_url).arg(&pkg_cache_dir);
        let out = clone_cmd
            .output()
            .map_err(|e| format!("Failed to invoke git for dependency '{}': {}", pkg_name, e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "git clone failed for '{}' ({}): {}",
                pkg_name,
                git_url,
                stderr.trim()
            ));
        }
        if let Some(target_ref) = target_ref {
            let co = Command::new("git")
                .args(["-C"])
                .arg(&pkg_cache_dir)
                .args(["checkout", target_ref])
                .output()
                .map_err(|e| {
                    format!(
                        "Failed to checkout '{}' for dependency '{}': {}",
                        target_ref, pkg_name, e
                    )
                })?;
            if !co.status.success() {
                let stderr = String::from_utf8_lossy(&co.stderr);
                return Err(format!(
                    "git checkout '{}' failed for '{}': {}",
                    target_ref,
                    pkg_name,
                    stderr.trim()
                ));
            }
        }
    }
    let rev_out = Command::new("git")
        .args(["-C"])
        .arg(&pkg_cache_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let src_tag = match rev_out {
        Some(rev) => format!("git:{}#{}", git_url, rev),
        None => format!("git:{}", git_url),
    };
    Ok((pkg_cache_dir, src_tag))
}

fn find_dep_entry(dep_dir: &Path) -> Result<String, String> {
    let manifest_path = dep_dir.join("conduit.toml");
    if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("Failed to read '{}': {}", manifest_path.display(), e))?;
        let m = parse_manifest(&raw)?;
        if let Some(p) = safe_join_path(dep_dir, &m.package.entry)
            && p.is_file()
        {
            return Ok(m.package.entry);
        }
    }
    for cand in ["src/lib.cdt", "lib.cdt", "src/main.cdt", "main.cdt"] {
        if let Some(p) = safe_join_path(dep_dir, cand)
            && p.is_file()
        {
            return Ok(cand.to_string());
        }
    }
    Err(format!(
        "Package '{}' has no entry file (expected src/lib.cdt, lib.cdt, or [package].entry)",
        dep_dir.display()
    ))
}

fn write_lockfile_for_manifest(
    manifest_dir: &Path,
    manifest: &Manifest,
    refresh_git: bool,
) -> Result<Lockfile, String> {
    let mut packages = BTreeMap::new();
    for (name, dep) in &manifest.dependencies {
        let (dep_dir, source) = resolve_dep_dir(manifest_dir, name, dep, refresh_git, None)?;
        let entry = find_dep_entry(&dep_dir)?;
        let checksum = compute_package_checksum(&dep_dir)?;
        packages.insert(
            name.clone(),
            LockEntry {
                name: name.clone(),
                source,
                checksum,
                entry,
            },
        );
    }
    let lock = Lockfile {
        version: 1,
        packages,
    };
    fs::write(manifest_dir.join("conduit.lock"), format_lockfile(&lock))
        .map_err(|e| format!("Failed to write conduit.lock: {}", e))?;
    Ok(lock)
}

pub fn resolve_package_import(search_dir: &Path, imp: &str) -> Result<Option<PathBuf>, String> {
    if imp.is_empty()
        || imp.starts_with("./")
        || imp.starts_with("../")
        || imp.starts_with('/')
        || imp.contains('\\')
        || imp.starts_with("cdt.")
    {
        return Ok(None);
    }
    let Some(manifest_dir) = find_manifest_dir(search_dir) else {
        return Ok(None);
    };
    let manifest_raw = fs::read_to_string(manifest_dir.join("conduit.toml"))
        .map_err(|e| format!("Failed to read conduit.toml: {}", e))?;
    let manifest = parse_manifest(&manifest_raw)?;

    let (pkg_name, sub_opt) = match imp.split_once('/') {
        Some((p, rest)) => (p, Some(rest)),
        None => (imp, None),
    };
    let Some(dep) = manifest.dependencies.get(pkg_name) else {
        return Ok(None);
    };

    let lock_path = manifest_dir.join("conduit.lock");
    let lock_entry = if lock_path.is_file() {
        let lock_raw = fs::read_to_string(&lock_path)
            .map_err(|e| format!("Failed to read conduit.lock: {}", e))?;
        let lock = parse_lockfile(&lock_raw)?;
        let entry = lock.packages.get(pkg_name).ok_or_else(|| {
            format!(
                "Dependency '{}' is missing from conduit.lock; run 'conduit update'",
                pkg_name
            )
        })?;
        Some(entry.clone())
    } else {
        None
    };

    let locked_rev = lock_entry
        .as_ref()
        .and_then(|e| locked_git_rev(&e.source));
    let (dep_dir, _) = resolve_dep_dir(&manifest_dir, pkg_name, dep, false, locked_rev)?;
    let locked_entry = if let Some(entry) = &lock_entry {
        let actual_checksum = compute_package_checksum(&dep_dir)?;
        if actual_checksum != entry.checksum {
            return Err(format!(
                "Lockfile checksum mismatch for package '{}' (expected {}, found {}); run 'conduit update' to refresh",
                pkg_name, entry.checksum, actual_checksum
            ));
        }
        Some(entry.entry.clone())
    } else {
        None
    };

    if let Some(sub) = sub_opt {
        if sub.is_empty() || sub.split('/').any(|s| s.is_empty() || s == "." || s == "..") {
            return Err(format!("Invalid package import path '{}'", imp));
        }
        let mut cands = Vec::new();
        if sub.ends_with(".cdt") {
            cands.push(format!("src/{}", sub));
            cands.push(sub.to_string());
        } else {
            cands.push(format!("src/{}.cdt", sub));
            cands.push(format!("{}.cdt", sub));
        }
        for cand in cands {
            if let Some(p) = safe_join_path(&dep_dir, &cand)
                && p.is_file()
            {
                return Ok(Some(p));
            }
        }
        return Err(format!("Cannot find module '{}' inside package '{}'", sub, pkg_name));
    }

    let entry_rel = match locked_entry {
        Some(e) => e,
        None => find_dep_entry(&dep_dir)?,
    };
    let Some(resolved) = safe_join_path(&dep_dir, &entry_rel) else {
        return Err(format!(
            "Unsafe entry path '{}' for package '{}'",
            entry_rel, pkg_name
        ));
    };
    if !resolved.is_file() {
        return Err(format!(
            "Package '{}' entry file '{}' does not exist",
            pkg_name,
            resolved.display()
        ));
    }
    Ok(Some(resolved))
}

pub fn cmd_init(dir: &Path, name: Option<&str>) -> Result<(), String> {
    let manifest_path = dir.join("conduit.toml");
    if manifest_path.exists() {
        return Err(format!(
            "Manifest already exists at '{}'",
            manifest_path.display()
        ));
    }
    let pkg_name = match name {
        Some(n) => {
            validate_pkg_name(n)?;
            n.to_string()
        }
        None => {
            let base = dir
                .canonicalize()
                .ok()
                .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
                .unwrap_or_else(|| "conduit-app".to_string());
            sanitize_pkg_name(&base)
        }
    };
    let entry = if dir.join("src/lib.cdt").is_file() {
        "src/lib.cdt".to_string()
    } else if dir.join("lib.cdt").is_file() {
        "lib.cdt".to_string()
    } else if dir.join("main.cdt").is_file() {
        "main.cdt".to_string()
    } else {
        "src/main.cdt".to_string()
    };
    let manifest = Manifest {
        package: PackageMeta {
            name: pkg_name,
            version: "0.1.0".to_string(),
            entry: entry.clone(),
        },
        dependencies: BTreeMap::new(),
    };
    fs::write(&manifest_path, format_manifest(&manifest))
        .map_err(|e| format!("Failed to write conduit.toml: {}", e))?;
    if entry == "src/main.cdt" && !dir.join("src/main.cdt").exists() {
        fs::create_dir_all(dir.join("src"))
            .map_err(|e| format!("Failed to create src directory: {}", e))?;
        fs::write(
            dir.join("src/main.cdt"),
            "export func main() -> Void {\n    print(\"Hello from Conduit!\")\n}\n",
        )
        .map_err(|e| format!("Failed to write src/main.cdt: {}", e))?;
    }
    let _ = write_lockfile_for_manifest(dir, &manifest, false)?;
    Ok(())
}

pub fn cmd_new(name: &str, parent_dir: &Path) -> Result<PathBuf, String> {
    validate_pkg_name(name)?;
    let proj_dir = parent_dir.join(name);
    if proj_dir.exists() {
        let has_manifest = proj_dir.join("conduit.toml").exists();
        let non_empty = fs::read_dir(&proj_dir)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if has_manifest || non_empty {
            return Err(format!(
                "Target directory '{}' already exists and is not empty",
                proj_dir.display()
            ));
        }
    }
    fs::create_dir_all(proj_dir.join("src"))
        .map_err(|e| format!("Failed to create '{}': {}", proj_dir.display(), e))?;
    fs::create_dir_all(proj_dir.join("tests"))
        .map_err(|e| format!("Failed to create tests directory: {}", e))?;
    let manifest = Manifest {
        package: PackageMeta {
            name: name.to_string(),
            version: "0.1.0".to_string(),
            entry: "src/main.cdt".to_string(),
        },
        dependencies: BTreeMap::new(),
    };
    fs::write(proj_dir.join("conduit.toml"), format_manifest(&manifest))
        .map_err(|e| format!("Failed to write conduit.toml: {}", e))?;
    fs::write(
        proj_dir.join("src/main.cdt"),
        "export func greet(name: String) -> String {\n    return \"Hello, {name}!\"\n}\n\nexport func main() -> Void {\n    print(greet(\"Conduit\"))\n}\n",
    )
    .map_err(|e| format!("Failed to write src/main.cdt: {}", e))?;
    fs::write(
        proj_dir.join("tests/main_test.cdt"),
        "import { greet } from \"../src/main\"\n\ntest \"greet returns greeting\" {\n    assert_eq(greet(\"World\"), \"Hello, World!\")\n}\n",
    )
    .map_err(|e| format!("Failed to write tests/main_test.cdt: {}", e))?;
    fs::write(proj_dir.join(".gitignore"), "target/\n.conduit/\n*.cdtb\n")
        .map_err(|e| format!("Failed to write .gitignore: {}", e))?;
    let _ = write_lockfile_for_manifest(&proj_dir, &manifest, false)?;
    Ok(proj_dir)
}

pub fn cmd_add(
    dir: &Path,
    pkg_name: &str,
    path: Option<&str>,
    git: Option<&str>,
    rev: Option<&str>,
    tag: Option<&str>,
) -> Result<(), String> {
    validate_pkg_name(pkg_name)?;
    if path.is_some() == git.is_some() {
        return Err(
            "conduit add requires either --path <dir> or --git <url>".to_string(),
        );
    }
    if path.is_some() && (rev.is_some() || tag.is_some()) {
        return Err("--rev and --tag can only be used with --git".to_string());
    }
    let manifest_dir = find_manifest_dir(dir).ok_or_else(|| {
        format!(
            "No conduit.toml found in '{}' or parent directories; run 'conduit init' first",
            dir.display()
        )
    })?;
    let raw = fs::read_to_string(manifest_dir.join("conduit.toml"))
        .map_err(|e| format!("Failed to read conduit.toml: {}", e))?;
    let mut manifest = parse_manifest(&raw)?;
    if pkg_name == manifest.package.name {
        return Err(format!("Package '{}' cannot depend on itself", pkg_name));
    }
    let prev = manifest.dependencies.insert(
        pkg_name.to_string(),
        DepSpec {
            path: path.map(str::to_string),
            git: git.map(str::to_string),
            rev: rev.map(str::to_string),
            tag: tag.map(str::to_string),
        },
    );
    match write_lockfile_for_manifest(&manifest_dir, &manifest, git.is_some()) {
        Ok(_) => {
            fs::write(manifest_dir.join("conduit.toml"), format_manifest(&manifest))
                .map_err(|e| format!("Failed to update conduit.toml: {}", e))?;
            Ok(())
        }
        Err(e) => {
            if let Some(old) = prev {
                manifest.dependencies.insert(pkg_name.to_string(), old);
            } else {
                manifest.dependencies.remove(pkg_name);
            }
            Err(e)
        }
    }
}

pub fn cmd_update(dir: &Path) -> Result<Lockfile, String> {
    let manifest_dir = find_manifest_dir(dir).ok_or_else(|| {
        format!(
            "No conduit.toml found in '{}' or parent directories",
            dir.display()
        )
    })?;
    let raw = fs::read_to_string(manifest_dir.join("conduit.toml"))
        .map_err(|e| format!("Failed to read conduit.toml: {}", e))?;
    let manifest = parse_manifest(&raw)?;
    write_lockfile_for_manifest(&manifest_dir, &manifest, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "conduit_pkg_test_{}_{}_{}",
            tag,
            std::process::id(),
            n
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn manifest_and_lockfile_roundtrip_and_validation() {
        let src = r#"
[package]
name = "my_service"
version = "0.2.0"
entry = "src/main.cdt"

[dependencies]
utils = { path = "../utils" }
netlib = { git = "https://example.com/netlib.git", tag = "v1.0.0" }
"#;
        let m = parse_manifest(src).unwrap();
        assert_eq!(m.package.name, "my_service");
        assert_eq!(m.dependencies.len(), 2);
        let serialized = format_manifest(&m);
        let reparsed = parse_manifest(&serialized).unwrap();
        assert_eq!(m, reparsed);

        assert!(parse_manifest("[package]\nname = \"Bad Name\"\n").is_err());
        assert!(parse_manifest("[package]\nname = \"app\"\n[dependencies]\nu = { path = \"a\", git = \"b\" }\n").is_err());

        let lock = Lockfile {
            version: 1,
            packages: BTreeMap::from([(
                "utils".to_string(),
                LockEntry {
                    name: "utils".to_string(),
                    source: "path:../utils".to_string(),
                    checksum: "abcd".to_string(),
                    entry: "src/lib.cdt".to_string(),
                },
            )]),
        };
        let lock_txt = format_lockfile(&lock);
        assert_eq!(parse_lockfile(&lock_txt).unwrap(), lock);
    }

    #[test]
    fn checksum_lockfile_verification_and_subpath_containment() {
        let root = temp_dir("resolve");
        let lib_dir = root.join("mylib");
        fs::create_dir_all(lib_dir.join("src")).unwrap();
        fs::write(
            lib_dir.join("conduit.toml"),
            "[package]\nname = \"mylib\"\nversion = \"0.1.0\"\nentry = \"src/lib.cdt\"\n",
        )
        .unwrap();
        fs::write(
            lib_dir.join("src/lib.cdt"),
            "export func add(a: Int, b: Int) -> Int { return a + b }\n",
        )
        .unwrap();
        fs::write(
            lib_dir.join("src/math.cdt"),
            "export func mul(a: Int, b: Int) -> Int { return a * b }\n",
        )
        .unwrap();

        let app_dir = cmd_new("myapp", &root).unwrap();
        cmd_add(&app_dir, "mylib", Some("../mylib"), None, None, None).unwrap();

        let resolved_entry = resolve_package_import(&app_dir.join("src"), "mylib")
            .unwrap()
            .expect("should resolve entry");
        assert_eq!(
            resolved_entry.canonicalize().unwrap(),
            lib_dir.join("src/lib.cdt").canonicalize().unwrap()
        );

        let resolved_sub = resolve_package_import(&app_dir.join("src"), "mylib/math")
            .unwrap()
            .expect("should resolve subpath");
        assert_eq!(
            resolved_sub.canonicalize().unwrap(),
            lib_dir.join("src/math.cdt").canonicalize().unwrap()
        );

        assert!(resolve_package_import(&app_dir, "mylib/../../etc/passwd").is_err());

        // Modifying dependency triggers lockfile checksum mismatch until conduit update
        fs::write(
            lib_dir.join("src/lib.cdt"),
            "export func add(a: Int, b: Int) -> Int { return a + b + 1 }\n",
        )
        .unwrap();
        let err = resolve_package_import(&app_dir, "mylib").unwrap_err();
        assert!(err.contains("checksum mismatch"), "got: {err}");

        cmd_update(&app_dir).unwrap();
        assert!(resolve_package_import(&app_dir, "mylib").unwrap().is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn locked_git_rev_extracts_commit_sha() {
        assert_eq!(
            locked_git_rev("git:https://example.com/lib.git#abcdef123456"),
            Some("abcdef123456")
        );
        assert_eq!(locked_git_rev("git:https://example.com/lib.git"), None);
        assert_eq!(locked_git_rev("path:../mylib"), None);
    }
}
