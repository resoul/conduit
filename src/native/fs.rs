use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::vm::Permissions;

use crate::vm::value::{
    ListStorage, Obj, SCHEMA_FS_ERROR, SCHEMA_FS_READER, SCHEMA_FS_WRITER, StructData,
};
use crate::vm::string::VmString;

pub const FS_BUF_CAP: usize = 64 * 1024;

// EXT_FS_UNARY aux codes
pub const FS_READ_TEXT: u8 = 0;
pub const FS_READ_LINES: u8 = 1;
pub const FS_EXISTS: u8 = 2;
pub const FS_IS_FILE: u8 = 3;
pub const FS_IS_DIR: u8 = 4;
pub const FS_SIZE: u8 = 5;
pub const FS_LIST_DIR: u8 = 6;
pub const FS_MKDIR_ALL: u8 = 7;
pub const FS_REMOVE: u8 = 8;
pub const FS_OPEN_READ: u8 = 9;
pub const FS_OPEN_WRITE: u8 = 10;
pub const FS_OPEN_APPEND: u8 = 11;
pub const FS_READER_READ_LINE: u8 = 12;
pub const FS_READER_CLOSE: u8 = 13;
pub const FS_WRITER_FLUSH: u8 = 14;
pub const FS_WRITER_CLOSE: u8 = 15;
pub const FS_GLOB: u8 = 16;
pub const FS_TEMP_DIR: u8 = 17;
pub const FS_CREATE_TEMP_FILE: u8 = 18;
pub const FS_CREATE_TEMP_DIR: u8 = 19;

// EXT_FS_BINARY aux codes
pub const FS_WRITE_TEXT: u8 = 0;
pub const FS_APPEND_TEXT: u8 = 1;
pub const FS_WRITE_ATOMIC: u8 = 2;
pub const FS_COPY: u8 = 3;
pub const FS_RENAME: u8 = 4;
pub const FS_WRITER_WRITE: u8 = 5;
pub const FS_WRITER_WRITE_LINE: u8 = 6;
pub const FS_READER_READ_CHUNK: u8 = 7;
pub const FS_EACH_LINE: u8 = 8;
pub const FS_WRITER_WRITE_LINES: u8 = 9;
pub const FS_WALK: u8 = 10;

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn make_fs_error(kind: &str, path: &str, message: impl Into<String>) -> Obj {
    let mut s = StructData::new(SCHEMA_FS_ERROR, 0, 3);
    s.set_obj(0, Obj::str(kind));
    s.set_obj(1, Obj::str(path));
    s.set_obj(2, Obj::str(message));
    Obj::Record(Arc::new(s))
}

pub fn io_err_obj(path: &str, err: &io::Error) -> Obj {
    let kind = match err.kind() {
        io::ErrorKind::NotFound => "not_found",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::AlreadyExists => "already_exists",
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => "invalid_input",
        _ => "io",
    };
    make_fs_error(kind, path, err.to_string())
}

#[inline]
pub fn make_reader_handle(id: usize) -> Obj {
    let mut s = StructData::new(SCHEMA_FS_READER, 1, 0);
    s.inline_scalars[0] = id as u64;
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_writer_handle(id: usize) -> Obj {
    let mut s = StructData::new(SCHEMA_FS_WRITER, 1, 0);
    s.inline_scalars[0] = id as u64;
    Obj::Record(Arc::new(s))
}

pub fn read_text(path: &str) -> Obj {
    match fs::read_to_string(path) {
        Ok(s) => Obj::str(s),
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn read_lines(path: &str) -> Obj {
    match fs::read_to_string(path) {
        Ok(s) => {
            let mut items = Vec::with_capacity((s.len() / 48).max(16));
            let text = Arc::new(s);
            items.extend(text.lines().map(|line| {
                let start = line.as_ptr() as usize - text.as_ptr() as usize;
                Obj::Str(Arc::new(VmString::shared(
                    Arc::clone(&text),
                    start..start + line.len(),
                )))
            }));
            Obj::List(ListStorage::Obj(Arc::new(items)))
        }
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn size(path: &str) -> Obj {
    match fs::metadata(path) {
        Ok(m) => Obj::boxed_int(m.len() as i64),
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn list_dir(path: &str) -> Obj {
    let entries = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(e) => return io_err_obj(path, &e),
    };
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) => names.push(Obj::str(e.file_name().to_string_lossy().into_owned())),
            Err(e) => return io_err_obj(path, &e),
        }
    }
    Obj::List(ListStorage::Obj(Arc::new(names)))
}

pub fn mkdir_all(path: &str) -> Obj {
    match fs::create_dir_all(path) {
        Ok(()) => Obj::Empty,
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn remove_path(path: &str) -> Obj {
    let p = Path::new(path);
    let res = if p.is_dir() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    match res {
        Ok(()) => Obj::Empty,
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn write_text(path: &str, data: &str) -> Obj {
    match fs::write(path, data.as_bytes()) {
        Ok(()) => Obj::Empty,
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn append_text(path: &str, data: &str) -> Obj {
    let mut f = match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => f,
        Err(e) => return io_err_obj(path, &e),
    };
    match f.write_all(data.as_bytes()) {
        Ok(()) => Obj::Empty,
        Err(e) => io_err_obj(path, &e),
    }
}

pub fn write_atomic(path: &str, data: &str) -> Obj {
    let p = Path::new(path);
    let parent = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".conduit_tmp_{}_{}", std::process::id(), seq));
    if let Err(e) = fs::write(&tmp, data.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return io_err_obj(path, &e);
    }
    match fs::rename(&tmp, p) {
        Ok(()) => Obj::Empty,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            io_err_obj(path, &e)
        }
    }
}

pub fn copy_file(src: &str, dst: &str) -> Obj {
    match fs::copy(src, dst) {
        Ok(_) => Obj::Empty,
        Err(e) => io_err_obj(src, &e),
    }
}

pub fn rename_path(src: &str, dst: &str) -> Obj {
    match fs::rename(src, dst) {
        Ok(()) => Obj::Empty,
        Err(e) => io_err_obj(src, &e),
    }
}

pub fn open_buf_reader(path: &str) -> Result<BufReader<File>, Obj> {
    File::open(path)
        .map(|f| BufReader::with_capacity(FS_BUF_CAP, f))
        .map_err(|e| io_err_obj(path, &e))
}

pub fn open_buf_writer(path: &str, append: bool) -> Result<BufWriter<File>, Obj> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    opts.open(path)
        .map(|f| BufWriter::with_capacity(FS_BUF_CAP, f))
        .map_err(|e| io_err_obj(path, &e))
}

pub fn reader_read_line(reader: &mut BufReader<File>) -> Obj {
    match reader.fill_buf() {
        Ok([]) => return Obj::Empty,
        Ok(buf) => {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let end = if pos > 0 && buf[pos - 1] == b'\r' {
                    pos - 1
                } else {
                    pos
                };
                let res = match std::str::from_utf8(&buf[..end]) {
                    Ok(s) => Obj::str(s),
                    Err(e) => make_fs_error("invalid_input", "<reader>", e.to_string()),
                };
                reader.consume(pos + 1);
                return res;
            }
        }
        Err(e) => return io_err_obj("<reader>", &e),
    }

    let mut line = String::with_capacity(256);
    match reader.read_line(&mut line) {
        Ok(0) => Obj::Empty,
        Ok(_) => {
            if line.ends_with('\n') {
                line.pop();
                if line.ends_with('\r') {
                    line.pop();
                }
            }
            Obj::str(line)
        }
        Err(e) => io_err_obj("<reader>", &e),
    }
}

pub fn reader_read_chunk(reader: &mut BufReader<File>, max_bytes: usize) -> Obj {
    if max_bytes == 0 {
        return Obj::str(String::new());
    }
    if reader.buffer().is_empty() && max_bytes >= FS_BUF_CAP {
        let mut out = vec![0u8; max_bytes];
        let mut filled = 0usize;
        let file = reader.get_mut();
        while filled < max_bytes {
            match file.read(&mut out[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return io_err_obj("<reader>", &e),
            }
        }
        if filled == 0 {
            return Obj::Empty;
        }
        out.truncate(filled);
        if let Err(e) = std::str::from_utf8(&out)
            && e.error_len().is_none()
        {
            for _ in 0..3 {
                let mut b = [0u8; 1];
                match file.read(&mut b) {
                    Ok(1) => {
                        out.push(b[0]);
                        if std::str::from_utf8(&out).is_ok() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        return match String::from_utf8(out) {
            Ok(s) => Obj::str(s),
            Err(e) => make_fs_error("invalid_input", "<reader>", e.to_string()),
        };
    }
    match reader.fill_buf() {
        Ok([]) => Obj::Empty,
        Ok(buf) if max_bytes <= buf.len() || buf.len() < FS_BUF_CAP => {
            let take = buf.len().min(max_bytes);
            match std::str::from_utf8(&buf[..take]) {
                Ok(s) => {
                    let res = Obj::str(s);
                    reader.consume(take);
                    res
                }
                Err(e) if e.error_len().is_none() => {
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        let s = std::str::from_utf8(&buf[..valid]).expect("validated prefix");
                        let res = Obj::str(s);
                        reader.consume(valid);
                        res
                    } else {
                        // max_bytes < char_len (e.g. read_chunk(1) on a 2..4-byte char):
                        // advance just enough bytes from the buffer to yield one full char.
                        let end = buf.len().min(4);
                        for len in (take + 1)..=end {
                            if let Ok(s) = std::str::from_utf8(&buf[..len]) {
                                let res = Obj::str(s);
                                reader.consume(len);
                                return res;
                            }
                        }
                        make_fs_error("invalid_input", "<reader>", e.to_string())
                    }
                }
                Err(e) => make_fs_error("invalid_input", "<reader>", e.to_string()),
            }
        }
        Ok(_) => {
            let mut out = Vec::with_capacity(max_bytes);
            match reader.take(max_bytes as u64).read_to_end(&mut out) {
                Ok(0) => Obj::Empty,
                Ok(_) => {
                    if let Err(e) = std::str::from_utf8(&out)
                        && e.error_len().is_none()
                    {
                        for _ in 0..3 {
                            let mut b = [0u8; 1];
                            match reader.read(&mut b) {
                                Ok(1) => {
                                    out.push(b[0]);
                                    if std::str::from_utf8(&out).is_ok() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                    match String::from_utf8(out) {
                        Ok(s) => Obj::str(s),
                        Err(e) => make_fs_error("invalid_input", "<reader>", e.to_string()),
                    }
                }
                Err(e) => io_err_obj("<reader>", &e),
            }
        }
        Err(e) => io_err_obj("<reader>", &e),
    }
}

const MAX_WALK_DEPTH: usize = 256;

#[cfg(unix)]
type DirKey = (u64, u64);
#[cfg(not(unix))]
type DirKey = PathBuf;

fn dir_key_for_meta(path: &Path, meta: &fs::Metadata) -> Option<DirKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        fs::canonicalize(path).ok()
    }
}

#[allow(clippy::clone_on_copy)]
fn enter_visited_dir(
    visited: &mut HashSet<DirKey>,
    path: &Path,
    meta: &fs::Metadata,
) -> Option<DirKey> {
    let key = dir_key_for_meta(path, meta)?;
    if visited.insert(key.clone()) {
        Some(key)
    } else {
        None
    }
}

fn match_glob_segment(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = name.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn sorted_dir_entries(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push((name, entry.path()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn format_rel_path(path: &Path, strip_dot: bool) -> String {
    let raw = path.to_string_lossy();
    if strip_dot
        && let Some(stripped) = raw.strip_prefix("./").or_else(|| raw.strip_prefix(".\\"))
    {
        return stripped.to_string();
    }
    raw.into_owned()
}

#[allow(clippy::too_many_arguments)]
fn walk_glob_rec(
    cur_dir: &Path,
    pat_segs: &[String],
    seg_idx: usize,
    strip_dot: bool,
    depth: usize,
    visited: &mut HashSet<DirKey>,
    out: &mut BTreeSet<String>,
    permissions: &Permissions,
) -> Result<(), Result<Obj, String>> {
    if seg_idx >= pat_segs.len() {
        return Ok(());
    }
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let cur_str = cur_dir.to_string_lossy();
    permissions.check_read(cur_str.as_ref()).map_err(Err)?;

    if pat_segs[seg_idx] == "**" {
        if seg_idx + 1 < pat_segs.len() {
            walk_glob_rec(
                cur_dir,
                pat_segs,
                seg_idx + 1,
                strip_dot,
                depth,
                visited,
                out,
                permissions,
            )?;
        }
        let Ok(entries) = sorted_dir_entries(cur_dir) else {
            return Ok(());
        };
        for (_name, path) in entries {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if seg_idx + 1 == pat_segs.len() {
                    let s = format_rel_path(&path, strip_dot);
                    permissions.check_read(&s).map_err(Err)?;
                    out.insert(s);
                }
                if let Some(key) = enter_visited_dir(visited, &path, &meta) {
                    walk_glob_rec(
                        &path,
                        pat_segs,
                        seg_idx,
                        strip_dot,
                        depth + 1,
                        visited,
                        out,
                        permissions,
                    )?;
                    visited.remove(&key);
                }
            } else if seg_idx + 1 == pat_segs.len() {
                let s = format_rel_path(&path, strip_dot);
                permissions.check_read(&s).map_err(Err)?;
                out.insert(s);
            }
        }
        return Ok(());
    }

    let Ok(entries) = sorted_dir_entries(cur_dir) else {
        return Ok(());
    };
    let pat_seg = &pat_segs[seg_idx];
    for (name, path) in entries {
        if !match_glob_segment(pat_seg, &name) {
            continue;
        }
        if seg_idx + 1 == pat_segs.len() {
            if fs::symlink_metadata(&path).is_ok() {
                let s = format_rel_path(&path, strip_dot);
                permissions.check_read(&s).map_err(Err)?;
                out.insert(s);
            }
        } else if let Ok(meta) = fs::metadata(&path)
            && meta.is_dir()
            && let Some(key) = enter_visited_dir(visited, &path, &meta)
        {
            walk_glob_rec(
                &path,
                pat_segs,
                seg_idx + 1,
                strip_dot,
                depth + 1,
                visited,
                out,
                permissions,
            )?;
            visited.remove(&key);
        }
    }
    Ok(())
}

/// Expands `*`, `**`, and `?` file glob patterns deterministically while guarding permissions and symlink cycles.
pub fn glob_paths_checked(pattern: &str, permissions: &Permissions) -> Result<Obj, String> {
    if pattern.is_empty() || pattern.contains('\0') {
        return Ok(make_fs_error("invalid_input", pattern, "Invalid glob pattern"));
    }
    let normalized = pattern.replace('\\', "/");
    let has_leading_slash = normalized.starts_with('/');
    let had_dot_prefix = normalized.starts_with("./");
    let raw_parts: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if raw_parts.is_empty() {
        permissions.check_read(pattern)?;
        return Ok(Obj::List(ListStorage::Obj(Arc::new(Vec::new()))));
    }

    let first_wild = raw_parts
        .iter()
        .position(|s| s.contains('*') || s.contains('?'))
        .unwrap_or(raw_parts.len());

    let mut base_dir = PathBuf::new();
    if has_leading_slash {
        base_dir.push("/");
    }
    for part in &raw_parts[..first_wild] {
        base_dir.push(part);
    }
    let strip_dot = if first_wild == 0 && !has_leading_slash {
        base_dir.push(".");
        !had_dot_prefix
    } else {
        false
    };

    let base_str = base_dir.to_string_lossy().into_owned();
    permissions.check_read(&base_str)?;

    if first_wild == raw_parts.len() {
        let mut items = Vec::new();
        if fs::symlink_metadata(&base_dir).is_ok() {
            items.push(Obj::str(pattern));
        }
        return Ok(Obj::List(ListStorage::Obj(Arc::new(items))));
    }

    let Ok(base_meta) = fs::metadata(&base_dir) else {
        return Ok(Obj::List(ListStorage::Obj(Arc::new(Vec::new()))));
    };
    if !base_meta.is_dir() {
        return Ok(Obj::List(ListStorage::Obj(Arc::new(Vec::new()))));
    }

    let pat_segs: Vec<String> = raw_parts[first_wild..]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut visited = HashSet::new();
    if let Some(k) = dir_key_for_meta(&base_dir, &base_meta) {
        visited.insert(k);
    }
    let mut matches = BTreeSet::new();
    if let Err(res) = walk_glob_rec(
        &base_dir,
        &pat_segs,
        0,
        strip_dot,
        0,
        &mut visited,
        &mut matches,
        permissions,
    ) {
        return res;
    }

    let objs: Vec<Obj> = matches.into_iter().map(Obj::str).collect();
    Ok(Obj::List(ListStorage::Obj(Arc::new(objs))))
}

fn walk_dir_rec(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    visited: &mut HashSet<DirKey>,
    out: &mut Vec<Obj>,
    permissions: &Permissions,
) -> Result<(), Result<Obj, String>> {
    if depth >= max_depth {
        return Ok(());
    }
    let dir_str = dir.to_string_lossy();
    permissions.check_read(dir_str.as_ref()).map_err(Err)?;
    let entries = sorted_dir_entries(dir).map_err(|e| Ok(io_err_obj(dir_str.as_ref(), &e)))?;
    for (_name, path) in entries {
        let p_str = path.to_string_lossy().into_owned();
        permissions.check_read(&p_str).map_err(Err)?;
        out.push(Obj::str(&p_str));
        if depth + 1 < max_depth
            && let Ok(meta) = fs::metadata(&path)
            && meta.is_dir()
            && let Some(key) = enter_visited_dir(visited, &path, &meta)
        {
            walk_dir_rec(&path, depth + 1, max_depth, visited, out, permissions)?;
            visited.remove(&key);
        }
    }
    Ok(())
}

/// Recursively lists entries under `dir` in sorted deterministic order up to `max_depth` (`< 0` = unbounded up to 256).
pub fn walk_dir_checked(
    dir: &str,
    max_depth: i64,
    permissions: &Permissions,
) -> Result<Obj, String> {
    permissions.check_read(dir)?;
    let root = Path::new(dir);
    let meta = match fs::metadata(root) {
        Ok(m) => m,
        Err(e) => return Ok(io_err_obj(dir, &e)),
    };
    if !meta.is_dir() {
        return Ok(make_fs_error("invalid_input", dir, "Path is not a directory"));
    }
    if max_depth == 0 {
        return Ok(Obj::List(ListStorage::Obj(Arc::new(Vec::new()))));
    }
    let limit = if max_depth < 0 {
        MAX_WALK_DEPTH
    } else {
        (max_depth as usize).min(MAX_WALK_DEPTH)
    };
    let mut visited = HashSet::new();
    if let Some(k) = dir_key_for_meta(root, &meta) {
        visited.insert(k);
    }
    let mut out = Vec::new();
    match walk_dir_rec(root, 0, limit, &mut visited, &mut out, permissions) {
        Ok(()) => Ok(Obj::List(ListStorage::Obj(Arc::new(out)))),
        Err(res) => res,
    }
}

/// Returns the OS temporary directory path after verifying read permission.
pub fn temp_dir_checked(permissions: &Permissions) -> Result<Obj, String> {
    let dir = std::env::temp_dir();
    let s = dir.to_string_lossy().into_owned();
    permissions.check_read(&s)?;
    Ok(Obj::str(s))
}

fn validate_temp_prefix(prefix: &str) -> Result<(), Obj> {
    if prefix.contains(['/', '\\', '\0']) || prefix.contains("..") {
        return Err(make_fs_error(
            "invalid_input",
            prefix,
            "Temporary name prefix cannot contain path separators or '..'",
        ));
    }
    Ok(())
}

/// Atomically creates a unique temporary file in `std::env::temp_dir()` after verifying write permission.
pub fn create_temp_file_checked(prefix: &str, permissions: &Permissions) -> Result<Obj, String> {
    if let Err(err) = validate_temp_prefix(prefix) {
        return Ok(err);
    }
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("{}{}_{}.tmp", prefix, pid, seq));
        let cand_str = candidate.to_string_lossy().into_owned();
        permissions.check_write(&cand_str)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(_) => return Ok(Obj::str(cand_str)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Ok(io_err_obj(&cand_str, &e)),
        }
    }
    Ok(make_fs_error(
        "already_exists",
        &base.to_string_lossy(),
        "Failed to allocate unique temporary file",
    ))
}

/// Atomically creates a unique temporary directory in `std::env::temp_dir()` after verifying write permission.
pub fn create_temp_dir_checked(prefix: &str, permissions: &Permissions) -> Result<Obj, String> {
    if let Err(err) = validate_temp_prefix(prefix) {
        return Ok(err);
    }
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("{}{}_{}", prefix, pid, seq));
        let cand_str = candidate.to_string_lossy().into_owned();
        permissions.check_write(&cand_str)?;
        match fs::create_dir(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                }
                return Ok(Obj::str(cand_str));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Ok(io_err_obj(&cand_str, &e)),
        }
    }
    Ok(make_fs_error(
        "already_exists",
        &base.to_string_lossy(),
        "Failed to allocate unique temporary directory",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_lines_preserves_line_semantics_and_owns_the_snapshot() {
        let path = std::env::temp_dir().join(format!("conduit_read_lines_{}", std::process::id()));
        let path_str = path.to_str().unwrap();
        let long = "界".repeat(40_000);
        let long_input = format!("{long}\r\nend");
        let cases: Vec<(&str, Vec<&str>)> = vec![
            ("", vec![]),
            ("\n", vec![""]),
            ("\n\n", vec!["", ""]),
            ("a\n\nb\n", vec!["a", "", "b"]),
            ("a\r\nb\r\n", vec!["a", "b"]),
            ("a\rb\r", vec!["a\rb\r"]),
            ("\r\n\r\n", vec!["", ""]),
            ("Привет\n🌍\r\nfin", vec!["Привет", "🌍", "fin"]),
            ("\u{feff}a\0b", vec!["\u{feff}a\0b"]),
            (&long_input, vec![&long, "end"]),
        ];
        for (input, expected) in cases {
            fs::write(&path, input).unwrap();
            let result = read_lines(path_str);
            // Shared text is an owned snapshot, not a mapping of the file.
            fs::write(&path, "replaced").unwrap();
            fs::remove_file(&path).unwrap();
            let Obj::List(ListStorage::Obj(lines)) = result else { panic!("expected lines") };
            assert_eq!(lines.len(), expected.len());
            for (line, expected) in lines.iter().zip(expected) {
                assert_eq!(line, &Obj::str(expected));
            }
            if let Some(Obj::Str(first)) = lines.first() {
                let retained = Arc::clone(first);
                let expected = first.to_string();
                drop(lines);
                assert_eq!(retained.as_str(), expected);
            }
        }
        fs::write(&path, b"valid\ninvalid\xff\n").unwrap();
        let error = read_lines(path_str);
        assert!(matches!(error, Obj::Record(ref rec)
            if rec.schema_id == SCHEMA_FS_ERROR && rec.get_obj(0) == &Obj::str("invalid_input")));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn glob_walk_and_temp_utilities_handle_cycles_and_depth() {
        let perms = Permissions::allow_all();
        let Obj::Str(root_s) = create_temp_dir_checked("cdt_fs_u_", &perms).unwrap() else {
            panic!("expected temp dir");
        };
        let root = PathBuf::from(root_s.as_str());
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("top.cdt"), "1").unwrap();
        fs::write(root.join("a/one.cdt"), "2").unwrap();
        fs::write(root.join("a/b/two.cdt"), "3").unwrap();
        fs::write(root.join("a/b/skip.txt"), "4").unwrap();

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&root, root.join("a/loop_root"));
        }

        let pat = format!("{}/**/*.cdt", root.display());
        let Obj::List(ListStorage::Obj(matched)) = glob_paths_checked(&pat, &perms).unwrap() else {
            panic!("expected glob list");
        };
        let names: Vec<&str> = matched
            .iter()
            .filter_map(|o| match o {
                Obj::Str(s) => Path::new(s.as_str()).file_name()?.to_str(),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["two.cdt", "one.cdt", "top.cdt"]);

        let Obj::List(ListStorage::Obj(walk_1)) = walk_dir_checked(root.to_str().unwrap(), 1, &perms).unwrap() else {
            panic!("expected walk list");
        };
        assert_eq!(walk_1.len(), 2); // `a` and `top.cdt`

        let Obj::List(ListStorage::Obj(walk_all)) = walk_dir_checked(root.to_str().unwrap(), -1, &perms).unwrap() else {
            panic!("expected walk list");
        };
        assert!(walk_all.len() >= 5);

        let Obj::Str(td) = temp_dir_checked(&perms).unwrap() else {
            panic!("expected temp_dir");
        };
        assert!(!td.is_empty());

        let Obj::Str(tf) = create_temp_file_checked("cdt_tmp_", &perms).unwrap() else {
            panic!("expected temp file");
        };
        assert!(Path::new(tf.as_str()).is_file());
        fs::remove_file(tf.as_str()).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
