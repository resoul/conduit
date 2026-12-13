use std::fmt;

pub const MAX_DEPTH: usize = 64;
pub const MAX_FIELD_NUMBER: u32 = 0x1FFF_FFFF;

pub const WIRE_VARINT: u32 = 0;
pub const WIRE_FIXED64: u32 = 1;
pub const WIRE_LEN: u32 = 2;
pub const WIRE_START_GROUP: u32 = 3;
pub const WIRE_END_GROUP: u32 = 4;
pub const WIRE_FIXED32: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoError(pub String);

impl ProtoError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtoError {}

#[inline]
pub fn is_reserved_proto_tag(tag: u32) -> bool {
    tag == 0 || tag > MAX_FIELD_NUMBER || (19_000..=19_999).contains(&tag)
}

#[inline]
pub fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
pub fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
pub fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[inline]
pub fn encode_tag(out: &mut Vec<u8>, field_num: u32, wire_type: u32) {
    encode_varint(out, (u64::from(field_num) << 3) | u64::from(wire_type));
}

#[inline]
pub fn encode_fixed32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn encode_fixed64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn encode_bytes(out: &mut Vec<u8>, field_num: u32, bytes: &[u8]) {
    encode_tag(out, field_num, WIRE_LEN);
    encode_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[inline]
pub fn encode_packed_varints(out: &mut Vec<u8>, field_num: u32, values: &[u64]) {
    if values.is_empty() {
        return;
    }
    let mut payload = Vec::with_capacity(values.len());
    for &v in values {
        encode_varint(&mut payload, v);
    }
    encode_bytes(out, field_num, &payload);
}

#[inline]
pub fn encode_packed_fixed64(out: &mut Vec<u8>, field_num: u32, values: &[u64]) {
    if values.is_empty() {
        return;
    }
    encode_tag(out, field_num, WIRE_LEN);
    encode_varint(out, (values.len() * 8) as u64);
    for &v in values {
        encode_fixed64(out, v);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRaw<'a> {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(&'a [u8]),
}

impl WireRaw<'_> {
    pub fn wire_type(&self) -> u32 {
        match self {
            Self::Varint(_) => WIRE_VARINT,
            Self::Fixed64(_) => WIRE_FIXED64,
            Self::Fixed32(_) => WIRE_FIXED32,
            Self::Bytes(_) => WIRE_LEN,
        }
    }

    pub fn wire_name(&self) -> &'static str {
        match self {
            Self::Varint(_) => "varint",
            Self::Fixed64(_) => "fixed64",
            Self::Fixed32(_) => "fixed32",
            Self::Bytes(_) => "length-delimited",
        }
    }
}

pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn is_done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_byte(&mut self) -> Result<u8, ProtoError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| ProtoError::new("unexpected EOF while decoding protobuf"))?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_varint(&mut self) -> Result<u64, ProtoError> {
        let mut result: u64 = 0;
        for i in 0..10 {
            let b = self.read_byte()?;
            if i == 9 && b > 1 {
                return Err(ProtoError::new("varint overflows 64 bits"));
            }
            result |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(ProtoError::new("varint exceeds 10 bytes"))
    }

    pub fn read_tag(&mut self) -> Result<(u32, u32), ProtoError> {
        let raw = self.read_varint()?;
        let field_num = raw >> 3;
        if field_num == 0 || field_num > u64::from(MAX_FIELD_NUMBER) {
            return Err(ProtoError::new(format!(
                "invalid protobuf field number {}",
                field_num
            )));
        }
        let wire_type = (raw & 0x7) as u32;
        if wire_type == WIRE_START_GROUP || wire_type == WIRE_END_GROUP {
            return Err(ProtoError::new("legacy protobuf groups are unsupported"));
        }
        if !matches!(
            wire_type,
            WIRE_VARINT | WIRE_FIXED64 | WIRE_LEN | WIRE_FIXED32
        ) {
            return Err(ProtoError::new(format!(
                "unsupported protobuf wire type {}",
                wire_type
            )));
        }
        Ok((field_num as u32, wire_type))
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], ProtoError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.buf.len())
            .ok_or_else(|| ProtoError::new("truncated length-delimited field"))?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_fixed32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_fixed64(&mut self) -> Result<u64, ProtoError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], ProtoError> {
        let len = self.read_varint()?;
        let len = usize::try_from(len)
            .map_err(|_| ProtoError::new("length-delimited field size overflow"))?;
        self.take(len)
    }

    pub fn read_field(&mut self) -> Result<(u32, WireRaw<'a>), ProtoError> {
        let (field_num, wire_type) = self.read_tag()?;
        let raw = match wire_type {
            WIRE_VARINT => WireRaw::Varint(self.read_varint()?),
            WIRE_FIXED64 => WireRaw::Fixed64(self.read_fixed64()?),
            WIRE_LEN => WireRaw::Bytes(self.read_bytes()?),
            WIRE_FIXED32 => WireRaw::Fixed32(self.read_fixed32()?),
            _ => unreachable!(),
        };
        Ok((field_num, raw))
    }

    pub fn skip_field(&mut self, wire_type: u32, depth: usize) -> Result<(), ProtoError> {
        if depth > MAX_DEPTH {
            return Err(ProtoError::new("protobuf nesting exceeds max depth"));
        }
        match wire_type {
            WIRE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_FIXED64 => {
                let _ = self.read_fixed64()?;
                Ok(())
            }
            WIRE_LEN => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WIRE_FIXED32 => {
                let _ = self.read_fixed32()?;
                Ok(())
            }
            WIRE_START_GROUP | WIRE_END_GROUP => {
                Err(ProtoError::new("legacy protobuf groups are unsupported"))
            }
            other => Err(ProtoError::new(format!(
                "unsupported protobuf wire type {}",
                other
            ))),
        }
    }
}

pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), ProtoError> {
    let mut r = WireReader::new(buf);
    let v = r.read_varint()?;
    Ok((v, r.pos))
}

pub fn decode_tag(buf: &[u8]) -> Result<(u32, u32, usize), ProtoError> {
    let mut r = WireReader::new(buf);
    let (f, w) = r.read_tag()?;
    Ok((f, w, r.pos))
}

pub fn decode_fixed32(buf: &[u8]) -> Result<(u32, usize), ProtoError> {
    let mut r = WireReader::new(buf);
    let v = r.read_fixed32()?;
    Ok((v, r.pos))
}

pub fn decode_fixed64(buf: &[u8]) -> Result<(u64, usize), ProtoError> {
    let mut r = WireReader::new(buf);
    let v = r.read_fixed64()?;
    Ok((v, r.pos))
}

pub fn decode_bytes(buf: &[u8]) -> Result<(&[u8], usize), ProtoError> {
    let mut r = WireReader::new(buf);
    let s = r.read_bytes()?;
    Ok((s, r.pos))
}

pub fn decode_packed_varints(buf: &[u8]) -> Result<Vec<u64>, ProtoError> {
    let mut r = WireReader::new(buf);
    let mut out = Vec::with_capacity(buf.len().min(64));
    while !r.is_done() {
        out.push(r.read_varint()?);
    }
    Ok(out)
}

pub fn decode_packed_fixed64(buf: &[u8]) -> Result<Vec<u64>, ProtoError> {
    if !buf.len().is_multiple_of(8) {
        return Err(ProtoError::new("packed fixed64 payload not a multiple of 8"));
    }
    let mut r = WireReader::new(buf);
    let mut out = Vec::with_capacity(buf.len() / 8);
    while !r.is_done() {
        out.push(r.read_fixed64()?);
    }
    Ok(out)
}

pub fn decode_packed_fixed32(buf: &[u8]) -> Result<Vec<u32>, ProtoError> {
    if !buf.len().is_multiple_of(4) {
        return Err(ProtoError::new("packed fixed32 payload not a multiple of 4"));
    }
    let mut r = WireReader::new(buf);
    let mut out = Vec::with_capacity(buf.len() / 4);
    while !r.is_done() {
        out.push(r.read_fixed32()?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_zigzag_and_tags_roundtrip() {
        for v in [0u64, 1, 127, 128, 150, 16_384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(&mut buf, v);
            let (dec, used) = decode_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(used, buf.len());
        }
        for s in [0i64, -1, 1, -2, 2, 123_456_789, -123_456_789, i64::MIN, i64::MAX] {
            assert_eq!(zigzag_decode(zigzag_encode(s)), s);
        }
        let mut msg = Vec::new();
        encode_bytes(&mut msg, 1, b"testing");
        let (f, w, off) = decode_tag(&msg).unwrap();
        assert_eq!((f, w), (1, WIRE_LEN));
        let (bytes, _) = decode_bytes(&msg[off..]).unwrap();
        assert_eq!(bytes, b"testing");
    }

    #[test]
    fn rejects_corrupt_wire_inputs() {
        // Overflow 10th byte > 1
        assert!(decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]).is_err());
        // Unterminated > 10 bytes
        assert!(decode_varint(&[0x80; 11]).is_err());
        // Tag 0
        assert!(decode_tag(&[0x00]).is_err());
        // Group wire type (3 and 4)
        assert!(decode_tag(&[(1 << 3) | 3]).is_err());
        assert!(decode_tag(&[(1 << 3) | 4]).is_err());
        // Truncated bytes
        assert!(decode_bytes(&[0x0a, 0x01, 0x02]).is_err());
        // Packed length mismatch
        assert!(decode_packed_fixed64(&[1, 2, 3]).is_err());
        assert!(decode_packed_fixed32(&[1, 2]).is_err());
    }
}
