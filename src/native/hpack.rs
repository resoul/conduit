//! HPACK (RFC 7541) header compression/decompression for HTTP/2.
//!
//! Full decoder supporting static table (61 entries), dynamic FIFO table, and
//! RFC 7541 Appendix B Huffman codes with strict padding & bomb limits.
//! Encoder uses static table indexing and literal-without-indexing (no Huffman,
//! no dynamic table entries) for minimal response headers and gRPC trailers.

use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;

pub type Header = (String, String);

pub const DEFAULT_TABLE_SIZE: usize = 4096;
pub const DEFAULT_MAX_HEADER_LIST_SIZE: usize = 16 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpackErrorKind {
    CompressionError,
    HeaderListTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpackError {
    pub kind: HpackErrorKind,
    pub message: String,
}

impl HpackError {
    fn compression(msg: impl Into<String>) -> Self {
        Self {
            kind: HpackErrorKind::CompressionError,
            message: msg.into(),
        }
    }

    fn too_large(msg: impl Into<String>) -> Self {
        Self {
            kind: HpackErrorKind::HeaderListTooLarge,
            message: msg.into(),
        }
    }
}

impl fmt::Display for HpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HpackError {}

const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

const HUFFMAN: [(u32, u8); 257] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10),
    (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14),
    (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23),
    (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22),
    (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22),
    (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23),
    (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22),
    (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27),
    (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
];

#[derive(Debug, Clone)]
pub struct DynamicTable {
    entries: VecDeque<Header>,
    size: usize,
    max_size: usize,
}

#[inline]
fn entry_size(name: &str, value: &str) -> usize {
    name.len() + value.len() + 32
}

impl DynamicTable {
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn size(&self) -> usize {
        self.size
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.entries.pop_back() {
                Some((name, value)) => self.size -= entry_size(&name, &value),
                None => break,
            }
        }
    }

    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict_to(max_size);
    }

    pub fn add(&mut self, name: String, value: String) {
        let size = entry_size(&name, &value);
        self.evict_to(self.max_size.saturating_sub(size));
        if size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.size += size;
        self.entries.push_front((name, value));
    }

    fn get(&self, index: usize) -> Option<&Header> {
        self.entries.get(index)
    }
}

fn lookup(table: &DynamicTable, index: usize) -> Result<Header, HpackError> {
    match index {
        0 => Err(HpackError::compression("HPACK header index 0 is invalid")),
        1..=61 => {
            let (name, value) = STATIC_TABLE[index - 1];
            Ok((name.to_string(), value.to_string()))
        }
        _ => table
            .get(index - 62)
            .cloned()
            .ok_or_else(|| HpackError::compression("HPACK header index out of bounds")),
    }
}

#[derive(Clone, Copy)]
enum Node {
    Empty,
    Next(usize),
    Leaf(u16),
}

fn huffman_tree() -> &'static Vec<[Node; 2]> {
    static TREE: OnceLock<Vec<[Node; 2]>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes: Vec<[Node; 2]> = vec![[Node::Empty; 2]];
        for (symbol, &(code, bits)) in HUFFMAN.iter().enumerate() {
            let mut at = 0usize;
            for i in (0..bits).rev() {
                let bit = ((code >> i) & 1) as usize;
                if i == 0 {
                    nodes[at][bit] = Node::Leaf(symbol as u16);
                } else {
                    let current = nodes[at][bit];
                    at = match current {
                        Node::Next(next) => next,
                        _ => {
                            nodes.push([Node::Empty; 2]);
                            let created = nodes.len() - 1;
                            nodes[at][bit] = Node::Next(created);
                            created
                        }
                    };
                }
            }
        }
        nodes
    })
}

pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, HpackError> {
    let tree = huffman_tree();
    let mut out = Vec::with_capacity(data.len().saturating_mul(2).min(DEFAULT_MAX_HEADER_LIST_SIZE));
    let mut at = 0usize;
    let mut pending_bits = 0u32;
    let mut all_ones = true;
    for &byte in data {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            pending_bits += 1;
            all_ones &= bit == 1;
            match tree[at][bit] {
                Node::Next(next) => at = next,
                Node::Leaf(256) => {
                    return Err(HpackError::compression("EOS symbol inside Huffman string"));
                }
                Node::Leaf(symbol) => {
                    out.push(symbol as u8);
                    at = 0;
                    pending_bits = 0;
                    all_ones = true;
                }
                Node::Empty => {
                    return Err(HpackError::compression("invalid HPACK Huffman code"));
                }
            }
        }
    }
    if pending_bits > 7 || !all_ones {
        return Err(HpackError::compression("invalid HPACK Huffman EOS padding"));
    }
    Ok(out)
}

#[allow(dead_code)]
pub fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut acc: u64 = 0;
    let mut bits_held = 0u32;
    for &byte in data {
        let (code, bits) = HUFFMAN[byte as usize];
        acc = (acc << bits) | u64::from(code);
        bits_held += u32::from(bits);
        while bits_held >= 8 {
            out.push((acc >> (bits_held - 8)) as u8);
            bits_held -= 8;
        }
        acc &= (1u64 << bits_held) - 1;
    }
    if bits_held > 0 {
        let pad = 8 - bits_held;
        out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
    }
    out
}

fn put_int(out: &mut Vec<u8>, flags: u8, prefix: u8, value: usize) {
    let max = (1usize << prefix) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    out.push(rest as u8);
}

fn put_string(out: &mut Vec<u8>, text: &str) {
    put_int(out, 0, 7, text.len());
    out.extend_from_slice(text.as_bytes());
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn byte(&mut self) -> Result<u8, HpackError> {
        let b = self
            .peek()
            .ok_or_else(|| HpackError::compression("truncated HPACK block"))?;
        self.pos += 1;
        Ok(b)
    }

    fn int(&mut self, prefix: u8) -> Result<usize, HpackError> {
        let max = (1usize << prefix) - 1;
        let first = self.byte()? as usize & max;
        if first < max {
            return Ok(first);
        }
        let mut value = max;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            if shift > 28 {
                return Err(HpackError::compression("HPACK integer overflow"));
            }
            value = value
                .checked_add(((b & 0x7f) as usize) << shift)
                .ok_or_else(|| HpackError::compression("HPACK integer overflow"))?;
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
    }

    fn string(&mut self, max_len: usize) -> Result<String, HpackError> {
        let huffman = self
            .peek()
            .ok_or_else(|| HpackError::compression("truncated HPACK string"))?
            & 0x80
            != 0;
        let len = self.int(7)?;
        if len > max_len {
            return Err(HpackError::too_large("HPACK string exceeds max header list limit"));
        }
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.buf.len())
            .ok_or_else(|| HpackError::compression("HPACK string out of bounds"))?;
        let raw = &self.buf[self.pos..end];
        self.pos = end;
        let bytes = if huffman {
            huffman_decode(raw)?
        } else {
            raw.to_vec()
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

pub struct HpackDecoder {
    table: DynamicTable,
    size_limit: usize,
    max_header_list_size: usize,
    max_headers: usize,
}

impl HpackDecoder {
    pub fn new(size_limit: usize) -> Self {
        Self::with_limits(
            size_limit,
            DEFAULT_MAX_HEADER_LIST_SIZE,
            DEFAULT_MAX_HEADERS,
        )
    }

    pub fn with_limits(
        size_limit: usize,
        max_header_list_size: usize,
        max_headers: usize,
    ) -> Self {
        Self {
            table: DynamicTable::new(size_limit),
            size_limit,
            max_header_list_size,
            max_headers,
        }
    }

    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<Header>, HpackError> {
        let mut cursor = Cursor { buf: block, pos: 0 };
        let mut headers = Vec::new();
        let mut total_size = 0usize;
        let mut saw_header = false;
        while let Some(first) = cursor.peek() {
            let (name, value) = if first & 0x80 != 0 {
                saw_header = true;
                let index = cursor.int(7)?;
                lookup(&self.table, index)?
            } else if first & 0x40 != 0 {
                saw_header = true;
                let (name, value) = self.literal(&mut cursor, 6)?;
                self.table.add(name.clone(), value.clone());
                (name, value)
            } else if first & 0x20 != 0 {
                if saw_header {
                    return Err(HpackError::compression(
                        "HPACK dynamic table size update must precede headers",
                    ));
                }
                let size = cursor.int(5)?;
                if size > self.size_limit {
                    return Err(HpackError::compression(
                        "HPACK dynamic table size exceeds limit",
                    ));
                }
                self.table.set_max_size(size);
                continue;
            } else {
                saw_header = true;
                self.literal(&mut cursor, 4)?
            };
            if headers.len() >= self.max_headers {
                return Err(HpackError::too_large("HPACK header count exceeds limit"));
            }
            total_size = total_size.saturating_add(entry_size(&name, &value));
            if total_size > self.max_header_list_size {
                return Err(HpackError::too_large("HPACK header list exceeds limit"));
            }
            headers.push((name, value));
        }
        Ok(headers)
    }

    fn literal(&self, cursor: &mut Cursor, prefix: u8) -> Result<Header, HpackError> {
        let index = cursor.int(prefix)?;
        let name = if index == 0 {
            cursor.string(self.max_header_list_size)?
        } else {
            lookup(&self.table, index)?.0
        };
        let value = cursor.string(self.max_header_list_size)?;
        Ok((name, value))
    }
}

/// Minimal stateless RFC 7541 encoder using static indices and unindexed plain strings.
pub fn encode(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(headers.len() * 16);
    for &(name, value) in headers {
        if let Some(pos) = STATIC_TABLE
            .iter()
            .position(|&(n, v)| n == name && v == value)
        {
            put_int(&mut out, 0x80, 7, pos + 1);
            continue;
        }
        match STATIC_TABLE.iter().position(|&(n, _)| n == name) {
            Some(pos) => put_int(&mut out, 0, 4, pos + 1),
            None => {
                put_int(&mut out, 0, 4, 0);
                put_string(&mut out, name);
            }
        }
        put_string(&mut out, value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn list(headers: &[(&str, &str)]) -> Vec<Header> {
        headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn huffman_code_is_prefix_free_and_complete() {
        let total: f64 = HUFFMAN.iter().map(|&(_, bits)| 0.5f64.powi(i32::from(bits))).sum();
        assert!((total - 1.0).abs() < 1e-12);
        for node in huffman_tree() {
            assert!(node.iter().all(|c| !matches!(c, Node::Empty)));
        }
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(huffman_decode(&huffman_encode(&all)).unwrap(), all);
    }

    #[test]
    fn appendix_c_vectors_decode_accurately() {
        let mut dec = HpackDecoder::new(4096);
        let h1 = dec
            .decode(&unhex("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
            .unwrap();
        assert_eq!(
            h1,
            list(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
        let h2 = dec.decode(&unhex("828684be5886a8eb10649cbf")).unwrap();
        assert_eq!(
            h2,
            list(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ])
        );
        assert_eq!(dec.table().len(), 2);
    }

    #[test]
    fn rejects_bad_huffman_padding_and_hpack_bomb() {
        assert!(huffman_decode(&[0x1f, 0x00]).is_err());
        let mut overpadded = huffman_encode(b"a");
        overpadded.push(0xff);
        assert!(huffman_decode(&overpadded).is_err());
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xff]).is_err());

        // HPACK bomb: index 62 repeated 100 times exceeds 16 KiB limit.
        let mut block = Vec::new();
        block.push(0x40);
        put_string(&mut block, "big");
        put_string(&mut block, &"x".repeat(2000));
        block.extend(std::iter::repeat_n(0xbe, 100));
        let mut dec = HpackDecoder::new(4096);
        let err = dec.decode(&block).unwrap_err();
        assert_eq!(err.kind, HpackErrorKind::HeaderListTooLarge);
    }

    #[test]
    fn encoder_roundtrips_with_decoder() {
        let headers = [
            (":status", "200"),
            ("content-type", "application/grpc"),
            ("grpc-status", "0"),
            ("grpc-message", "ok"),
        ];
        let raw = encode(&headers);
        assert_eq!(encode(&[(":status", "200")]), [0x88]);
        let mut dec = HpackDecoder::new(4096);
        assert_eq!(dec.decode(&raw).unwrap(), list(&headers));
        assert!(dec.table().is_empty());
    }
}
