use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Deref, Range};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

/// Fast non-cryptographic 64-bit FxHash over UTF-8 bytes (`0` reserved as uncomputed sentinel).
#[inline]
pub(crate) fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    const SEED: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = SEED;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        h = (h.rotate_left(5) ^ word).wrapping_mul(SEED);
    }
    for &b in rem {
        h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(SEED);
    }
    if h == 0 { 1 } else { h }
}

/// String contents behind Obj::Str's thin Arc pointer. Shared ranges avoid
/// allocating and copying a character buffer for every line of a text file.
pub struct VmString {
    storage: Storage,
    hash: AtomicU64,
}

impl Clone for VmString {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            storage: self.storage.clone(),
            hash: AtomicU64::new(self.hash.load(AtomicOrdering::Relaxed)),
        }
    }
}

const INLINE_CAPACITY: usize = 22;

#[derive(Clone)]
enum Storage {
    Owned(String),
    Inline {
        bytes: [u8; INLINE_CAPACITY],
        len: u8,
    },
    Shared {
        text: Arc<String>,
        range: Range<usize>,
    },
    Slice {
        base: Arc<VmString>,
        range: Range<usize>,
    },
}

/// Formats the full signed range into caller-provided storage.
#[inline]
pub(crate) fn format_i64(val: i64, buf: &mut [u8; 20]) -> &str {
    let mut idx = buf.len();
    let neg = val < 0;
    let mut n = val.unsigned_abs();
    loop {
        idx -= 1;
        buf[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        idx -= 1;
        buf[idx] = b'-';
    }
    // SAFETY: Every byte in the suffix is an ASCII digit or the minus sign.
    unsafe { std::str::from_utf8_unchecked(&buf[idx..]) }
}

impl VmString {
    pub(crate) fn concat_int(prefix: &str, value: i64) -> Self {
        let mut buf = [0; 20];
        let suffix = format_i64(value, &mut buf);
        let len = prefix.len() + suffix.len();
        if len <= INLINE_CAPACITY {
            let mut bytes = [0; INLINE_CAPACITY];
            bytes[..prefix.len()].copy_from_slice(prefix.as_bytes());
            bytes[prefix.len()..len].copy_from_slice(suffix.as_bytes());
            return Self {
                storage: Storage::Inline { bytes, len: len as u8 },
                hash: AtomicU64::new(0),
            };
        }
        let mut text = String::with_capacity(len);
        text.push_str(prefix);
        text.push_str(suffix);
        Self::from(text)
    }

    pub(crate) fn shared(text: Arc<String>, range: Range<usize>) -> Self {
        assert!(
            text.get(range.clone()).is_some(),
            "invalid UTF-8 string range"
        );
        Self {
            storage: Storage::Shared { text, range },
            hash: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn fx_hash(&self) -> u64 {
        let cached = self.hash.load(AtomicOrdering::Relaxed);
        if cached != 0 {
            return cached;
        }
        let h = fx_hash_bytes(self.as_bytes());
        self.hash.store(h, AtomicOrdering::Relaxed);
        h
    }

    #[inline]
    pub(crate) fn slice_arc(base: &Arc<VmString>, sub: Range<usize>) -> Self {
        assert!(
            base.as_str().get(sub.clone()).is_some(),
            "invalid UTF-8 string range"
        );
        let storage = match &base.storage {
            Storage::Shared { text, range } => Storage::Shared {
                text: Arc::clone(text),
                range: (range.start + sub.start)..(range.start + sub.end),
            },
            Storage::Slice { base: inner, range } => Storage::Slice {
                base: Arc::clone(inner),
                range: (range.start + sub.start)..(range.start + sub.end),
            },
            Storage::Inline { .. } | Storage::Owned(_) => Storage::Slice {
                base: Arc::clone(base),
                range: sub,
            },
        };
        Self {
            storage,
            hash: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.storage {
            Storage::Owned(text) => text,
            Storage::Inline { bytes, len } => {
                // SAFETY: Inline constructors copy complete UTF-8 strings into this prefix.
                unsafe { std::str::from_utf8_unchecked(&bytes[..*len as usize]) }
            }
            Storage::Shared { text, range } => {
                // SAFETY: shared() checks bounds and UTF-8 boundaries. Storage
                // is private, and the Arc keeps this String immutable and alive.
                // make_owned_mut() replaces a shared view before any mutation.
                unsafe { text.get_unchecked(range.clone()) }
            }
            Storage::Slice { base, range } => {
                // SAFETY: slice_arc() checks bounds and UTF-8 boundaries against
                // an immutable base VmString kept alive by Arc.
                unsafe { base.as_str().get_unchecked(range.clone()) }
            }
        }
    }

    /// Used by each_line to reuse a uniquely owned string buffer. Shared views
    /// must become owned before mutation, preserving every other string's value.
    pub(crate) fn make_owned_mut(&mut self) -> &mut String {
        *self.hash.get_mut() = 0;
        match &self.storage {
            Storage::Shared { text, range } => {
                self.storage = Storage::Owned(text[range.clone()].to_owned());
            }
            Storage::Slice { base, range } => {
                self.storage = Storage::Owned(base.as_str()[range.clone()].to_owned());
            }
            Storage::Inline { .. } => self.storage = Storage::Owned(self.as_str().to_owned()),
            Storage::Owned(_) => {}
        }
        let Storage::Owned(text) = &mut self.storage else {
            unreachable!()
        };
        text
    }
}

impl From<String> for VmString {
    fn from(text: String) -> Self {
        Self {
            storage: Storage::Owned(text),
            hash: AtomicU64::new(0),
        }
    }
}

impl From<&str> for VmString {
    fn from(text: &str) -> Self {
        if text.len() > INLINE_CAPACITY {
            return Self::from(text.to_owned());
        }
        let mut bytes = [0; INLINE_CAPACITY];
        bytes[..text.len()].copy_from_slice(text.as_bytes());
        Self {
            storage: Storage::Inline {
                bytes,
                len: text.len() as u8,
            },
            hash: AtomicU64::new(0),
        }
    }
}

impl Deref for VmString {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for VmString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for VmString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl fmt::Debug for VmString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

// Compare and hash contents, never the storage variant or backing-file range.
impl PartialEq for VmString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<str> for VmString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl Eq for VmString {}

impl PartialOrd for VmString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VmString {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for VmString {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, hash_map::DefaultHasher};

    #[test]
    fn shared_strings_use_content_for_equality_hash_and_order() {
        let text = Arc::new("prefix:Привет:tail".to_owned());
        let shared = VmString::shared(Arc::clone(&text), 7..19);
        let owned = VmString::from("Привет".to_owned());
        let other = VmString::shared(Arc::new("Привет!".to_owned()), 0..12);
        assert_eq!(shared.as_ptr(), text[7..].as_ptr());
        assert_eq!(shared, owned);
        assert_eq!(shared, other);
        assert_eq!(shared.cmp(&owned), Ordering::Equal);
        for value in [&shared, &owned, &other] {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            let mut reference = DefaultHasher::new();
            "Привет".hash(&mut reference);
            assert_eq!(hasher.finish(), reference.finish());
        }
        #[allow(clippy::mutable_key_type)]
        let mut map = HashMap::new();
        map.insert(shared, 1);
        map.insert(owned, 2);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(&other), Some(&2));
        let mut strings = [VmString::from("z"), other, VmString::from("a")];
        strings.sort();
        assert_eq!(
            strings.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            ["a", "z", "Привет"]
        );
    }

    #[test]
    fn short_strings_store_complete_utf8_and_support_slicing_and_mutation() {
        let text = "é".repeat(INLINE_CAPACITY / 2);
        let base = Arc::new(VmString::from(text.as_str()));
        assert!(matches!(base.storage, Storage::Inline { .. }));
        assert_eq!(base.as_str(), text);
        let mut slice = VmString::slice_arc(&base, 2..4);
        slice.make_owned_mut().push('!');
        assert_eq!(slice.as_str(), "é!");
        assert_eq!(base.as_str(), text);

        let longer = format!("{text}x");
        let long = VmString::from(longer.as_str());
        assert!(matches!(long.storage, Storage::Owned(_)));
        assert_eq!(long.as_str(), longer);
        let mut empty = VmString::from("");
        empty.make_owned_mut().push('x');
        assert_eq!(empty.as_str(), "x");
    }

    #[test]
    fn shared_string_survives_its_source_and_materializes_before_mutation() {
        let text = Arc::new("before\nline\nafter".to_owned());
        let mut line = VmString::shared(Arc::clone(&text), 7..11);
        let original_hash = line.fx_hash();
        assert_ne!(original_hash, 0);
        let snapshot = line.clone();
        drop(text);
        line.make_owned_mut().push('!');
        assert_ne!(line.fx_hash(), original_hash);
        assert_eq!(line.as_str(), "line!");
        assert_eq!(snapshot.as_str(), "line");
        assert_eq!(snapshot.fx_hash(), original_hash);
        let empty = VmString::shared(Arc::new("x".to_owned()), 1..1);
        assert!(empty.is_empty());
    }

    #[test]
    #[should_panic(expected = "invalid UTF-8 string range")]
    fn shared_string_rejects_non_character_boundary() {
        VmString::shared(Arc::new("é".to_owned()), 1..2);
    }

    #[test]
    #[should_panic(expected = "invalid UTF-8 string range")]
    fn shared_string_rejects_out_of_bounds_range() {
        VmString::shared(Arc::new("text".to_owned()), 0..5);
    }
}
