use std::sync::Arc;

use crate::proto::schema::{
    ProtoField, ProtoFieldType, ProtoMapKey, ProtoMessage, ProtoScalarKind, ProtoSchema,
};
use crate::proto::wire::{
    MAX_DEPTH, ProtoError, WIRE_FIXED64, WIRE_LEN, WIRE_VARINT, WireRaw, WireReader,
    decode_packed_fixed32, decode_packed_fixed64, decode_packed_varints, encode_bytes,
    encode_fixed64, encode_tag, encode_varint,
};
use crate::vm::value::{
    ListStorage, MapKey, MapVal, Obj, OrderedMap, SCHEMA_BOXED_BOOL, SCHEMA_BOXED_FLOAT,
    SCHEMA_BOXED_INT, StructData,
};
use crate::vm::string::VmString;

/// Value representation passed to/from VM boundary for encode/decode.
/// For `Void` (`is_empty == true`) messages use `Obj::Empty`.
/// For synthetic wrappers (`is_wrapper == true`), unary scalars are boxed (`SCHEMA_BOXED_*`) or plain `Obj`.
pub fn encode_obj(schema: &ProtoSchema, msg_id: u32, val: &Obj) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    encode_message(schema, msg_id, val, &mut out, 0)?;
    Ok(out)
}

pub fn decode_obj(schema: &ProtoSchema, msg_id: u32, bytes: &[u8]) -> Result<Obj, ProtoError> {
    decode_message(schema, msg_id, bytes, 0)
}

fn encode_message(
    schema: &ProtoSchema,
    msg_id: u32,
    val: &Obj,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::new("protobuf encode exceeds max depth"));
    }
    let msg = schema
        .messages
        .get(msg_id as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf message id"))?;
    if msg.is_empty {
        return Ok(());
    }
    if msg.is_wrapper {
        let field = msg
            .fields
            .first()
            .ok_or_else(|| ProtoError::new("wrapper message missing value field"))?;
        return encode_root_field(schema, field, val, out, depth);
    }
    let Obj::Record(rec) = val.resolved() else {
        return Err(ProtoError::new(format!(
            "expected struct '{}' when encoding protobuf",
            msg.name
        )));
    };
    for field in &msg.fields {
        encode_struct_field(schema, field, rec, out, depth)?;
    }
    Ok(())
}

fn encode_root_field(
    schema: &ProtoSchema,
    field: &ProtoField,
    val: &Obj,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    let resolved = val.resolved();
    match &field.ty {
        ProtoFieldType::Scalar(ProtoScalarKind::String | ProtoScalarKind::Bytes) => {
            encode_obj_field_value(schema, field, resolved, out, depth)
        }
        ProtoFieldType::Scalar(sk) => {
            let scalar = unbox_scalar(*sk, resolved)?;
            encode_scalar_tagged(field.tag, *sk, scalar, !field.optional, out)
        }
        ProtoFieldType::Enum(eid) => {
            let Obj::Record(r) = resolved else {
                return Err(ProtoError::new("expected boxed enum"));
            };
            let wire_val = map_vm_enum_to_wire(schema, *eid, r.get_scalar(0))?;
            if wire_val != 0 || field.optional {
                encode_tag(out, field.tag, WIRE_VARINT);
                encode_varint(out, wire_val);
            }
            Ok(())
        }
        ProtoFieldType::Message(_)
        | ProtoFieldType::Oneof(_)
        | ProtoFieldType::List(_)
        | ProtoFieldType::Map { .. } => encode_obj_field_value(schema, field, resolved, out, depth),
    }
}

fn unbox_scalar(sk: ProtoScalarKind, obj: &Obj) -> Result<u64, ProtoError> {
    match sk {
        ProtoScalarKind::Int64 => match obj {
            Obj::Record(r) if r.schema_id == SCHEMA_BOXED_INT => Ok(r.get_scalar(0)),
            _ => Err(ProtoError::new("expected boxed Int")),
        },
        ProtoScalarKind::Double => match obj {
            Obj::Record(r) if r.schema_id == SCHEMA_BOXED_FLOAT => Ok(r.get_scalar(0)),
            _ => Err(ProtoError::new("expected boxed Float")),
        },
        ProtoScalarKind::Bool => match obj {
            Obj::Record(r) if r.schema_id == SCHEMA_BOXED_BOOL => Ok(r.get_scalar(0)),
            _ => Err(ProtoError::new("expected boxed Bool")),
        },
        _ => Err(ProtoError::new("internal: unbox_scalar on non-scalar kind")),
    }
}

fn map_vm_enum_to_wire(schema: &ProtoSchema, eid: u32, vm_idx: u64) -> Result<u64, ProtoError> {
    let uenum = schema
        .enums
        .get(eid as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf enum id"))?;
    uenum
        .variants
        .iter()
        .find(|v| v.vm_variant_idx == vm_idx)
        .map(|v| v.tag as i64 as u64)
        .ok_or_else(|| ProtoError::new(format!("unknown enum variant index {}", vm_idx)))
}

fn encode_scalar_tagged(
    tag: u32,
    sk: ProtoScalarKind,
    bits: u64,
    omit_zero: bool,
    out: &mut Vec<u8>,
) -> Result<(), ProtoError> {
    match sk {
        ProtoScalarKind::Int64 => {
            if !omit_zero || bits != 0 {
                encode_tag(out, tag, WIRE_VARINT);
                encode_varint(out, bits);
            }
        }
        ProtoScalarKind::Bool => {
            let b = u64::from(bits != 0);
            if !omit_zero || b != 0 {
                encode_tag(out, tag, WIRE_VARINT);
                encode_varint(out, b);
            }
        }
        ProtoScalarKind::Double => {
            let is_zero = f64::from_bits(bits) == 0.0 && bits == 0;
            if !omit_zero || !is_zero {
                encode_tag(out, tag, WIRE_FIXED64);
                encode_fixed64(out, bits);
            }
        }
        _ => {
            return Err(ProtoError::new("expected numeric/bool scalar"));
        }
    }
    Ok(())
}

fn encode_struct_field(
    schema: &ProtoSchema,
    field: &ProtoField,
    rec: &StructData,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    if field.is_scalar_slot {
        let s = rec.get_scalar(field.slot_idx as usize);
        match &field.ty {
            ProtoFieldType::Scalar(sk) => {
                encode_scalar_tagged(field.tag, *sk, s, true, out)?;
            }
            ProtoFieldType::Enum(eid) => {
                let wire_val = map_vm_enum_to_wire(schema, *eid, s)?;
                if wire_val != 0 {
                    encode_tag(out, field.tag, WIRE_VARINT);
                    encode_varint(out, wire_val);
                }
            }
            _ => return Err(ProtoError::new("invalid scalar field type")),
        }
        return Ok(());
    }

    let val = rec.get_obj(field.slot_idx as usize).resolved();
    if field.optional && matches!(val, Obj::Empty) {
        return Ok(());
    }
    encode_obj_field_value(schema, field, val, out, depth)
}

fn encode_obj_field_value(
    schema: &ProtoSchema,
    field: &ProtoField,
    val: &Obj,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    match &field.ty {
        ProtoFieldType::Scalar(ProtoScalarKind::String) => {
            let Obj::Str(s) = val else {
                return Err(ProtoError::new(format!(
                    "expected String for field '{}'",
                    field.name
                )));
            };
            if field.optional || !s.is_empty() {
                encode_bytes(out, field.tag, s.as_bytes());
            }
            Ok(())
        }
        ProtoFieldType::Scalar(ProtoScalarKind::Bytes) => {
            let Obj::Bytes(b) = val else {
                return Err(ProtoError::new(format!(
                    "expected Bytes for field '{}'",
                    field.name
                )));
            };
            if field.optional || !b.is_empty() {
                encode_bytes(out, field.tag, b);
            }
            Ok(())
        }
        ProtoFieldType::Scalar(sk) => {
            let bits = unbox_scalar(*sk, val)?;
            encode_scalar_tagged(field.tag, *sk, bits, !field.optional, out)
        }
        ProtoFieldType::Enum(eid) => {
            let Obj::Record(r) = val else {
                return Err(ProtoError::new(format!(
                    "expected boxed enum for field '{}'",
                    field.name
                )));
            };
            let wire_val = map_vm_enum_to_wire(schema, *eid, r.get_scalar(0))?;
            if field.optional || wire_val != 0 {
                encode_tag(out, field.tag, WIRE_VARINT);
                encode_varint(out, wire_val);
            }
            Ok(())
        }
        ProtoFieldType::Message(sub_id) => {
            let mut inner = Vec::new();
            encode_message(schema, *sub_id, val, &mut inner, depth + 1)?;
            encode_bytes(out, field.tag, &inner);
            Ok(())
        }
        ProtoFieldType::Oneof(oid) => {
            let oneof = schema
                .oneofs
                .get(*oid as usize)
                .ok_or_else(|| ProtoError::new("invalid protobuf oneof id"))?;
            let Obj::Record(var_rec) = val else {
                return Err(ProtoError::new(format!(
                    "expected data enum '{}' for field '{}'",
                    oneof.name, field.name
                )));
            };
            let case = oneof
                .cases
                .iter()
                .find(|c| c.schema_id == var_rec.schema_id)
                .ok_or_else(|| {
                    ProtoError::new(format!("unknown variant schema in '{}'", oneof.name))
                })?;
            let mut inner_variant = Vec::new();
            encode_message(schema, case.message_id, val, &mut inner_variant, depth + 1)?;
            let mut inner_oneof = Vec::new();
            encode_bytes(&mut inner_oneof, case.tag, &inner_variant);
            encode_bytes(out, field.tag, &inner_oneof);
            Ok(())
        }
        ProtoFieldType::List(elem_ty) => encode_list(schema, field.tag, elem_ty, val, out, depth),
        ProtoFieldType::Map { key, value } => {
            encode_map(schema, field.tag, *key, value, val, out, depth)
        }
    }
}

fn encode_list(
    schema: &ProtoSchema,
    tag: u32,
    elem_ty: &ProtoFieldType,
    val: &Obj,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    let Obj::List(storage) = val else {
        return Err(ProtoError::new("expected List when encoding repeated field"));
    };
    match (elem_ty, storage) {
        (ProtoFieldType::Scalar(ProtoScalarKind::Int64), ListStorage::Int(items)) => {
            if items.is_empty() {
                return Ok(());
            }
            let mut packed = Vec::with_capacity(items.len());
            for &x in items.iter() {
                encode_varint(&mut packed, x as u64);
            }
            encode_bytes(out, tag, &packed);
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Double), ListStorage::Float(items)) => {
            if items.is_empty() {
                return Ok(());
            }
            encode_tag(out, tag, WIRE_LEN);
            encode_varint(out, (items.len() * 8) as u64);
            for &x in items.iter() {
                encode_fixed64(out, x.to_bits());
            }
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Bool), ListStorage::Obj(items)) => {
            if items.is_empty() {
                return Ok(());
            }
            let mut packed = Vec::with_capacity(items.len());
            for item in items.iter() {
                let b = unbox_scalar(ProtoScalarKind::Bool, item.resolved())?;
                encode_varint(&mut packed, u64::from(b != 0));
            }
            encode_bytes(out, tag, &packed);
            Ok(())
        }
        (ProtoFieldType::Enum(eid), ListStorage::Obj(items)) => {
            if items.is_empty() {
                return Ok(());
            }
            let mut packed = Vec::with_capacity(items.len());
            for item in items.iter() {
                let Obj::Record(r) = item.resolved() else {
                    return Err(ProtoError::new("expected boxed enum element"));
                };
                let wire_v = map_vm_enum_to_wire(schema, *eid, r.get_scalar(0))?;
                encode_varint(&mut packed, wire_v);
            }
            encode_bytes(out, tag, &packed);
            Ok(())
        }
        (ProtoFieldType::Enum(eid), ListStorage::Int(items)) => {
            if items.is_empty() {
                return Ok(());
            }
            let mut packed = Vec::with_capacity(items.len());
            for &x in items.iter() {
                let wire_v = map_vm_enum_to_wire(schema, *eid, x as u64)?;
                encode_varint(&mut packed, wire_v);
            }
            encode_bytes(out, tag, &packed);
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::String), ListStorage::Obj(items)) => {
            for item in items.iter() {
                let Obj::Str(s) = item.resolved() else {
                    return Err(ProtoError::new("expected String list element"));
                };
                encode_bytes(out, tag, s.as_bytes());
            }
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Bytes), ListStorage::Obj(items)) => {
            for item in items.iter() {
                let Obj::Bytes(b) = item.resolved() else {
                    return Err(ProtoError::new("expected Bytes list element"));
                };
                encode_bytes(out, tag, b);
            }
            Ok(())
        }
        (ProtoFieldType::Message(sub_id), ListStorage::Obj(items)) => {
            for item in items.iter() {
                let mut inner = Vec::new();
                encode_message(schema, *sub_id, item, &mut inner, depth + 1)?;
                encode_bytes(out, tag, &inner);
            }
            Ok(())
        }
        (ProtoFieldType::Oneof(oid), ListStorage::Obj(items)) => {
            let synthetic = ProtoField {
                name: String::new(),
                tag,
                optional: false,
                ty: ProtoFieldType::Oneof(*oid),
                slot_idx: 0,
                is_scalar_slot: false,
            };
            for item in items.iter() {
                encode_obj_field_value(schema, &synthetic, item.resolved(), out, depth)?;
            }
            Ok(())
        }
        _ => Err(ProtoError::new("mismatched ListStorage and protobuf repeated type")),
    }
}

fn encode_map(
    schema: &ProtoSchema,
    tag: u32,
    key_ty: ProtoMapKey,
    val_ty: &ProtoFieldType,
    val: &Obj,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtoError> {
    let Obj::Map(map) = val else {
        return Err(ProtoError::new("expected Map when encoding map field"));
    };
    let mut entry_buf = Vec::new();
    for (k, v) in map.entries() {
        entry_buf.clear();
        match (key_ty, k) {
            (ProtoMapKey::String, MapKey::Str(s)) => {
                if !s.is_empty() {
                    encode_bytes(&mut entry_buf, 1, s.as_bytes());
                }
            }
            (ProtoMapKey::Int64, MapKey::Int(i)) => {
                if *i != 0 {
                    encode_tag(&mut entry_buf, 1, WIRE_VARINT);
                    encode_varint(&mut entry_buf, *i as u64);
                }
            }
            (ProtoMapKey::Bool, MapKey::Bool(b)) => {
                if *b {
                    encode_tag(&mut entry_buf, 1, WIRE_VARINT);
                    encode_varint(&mut entry_buf, 1);
                }
            }
            _ => return Err(ProtoError::new("mismatched map key type")),
        }

        match (val_ty, v) {
            (ProtoFieldType::Scalar(ProtoScalarKind::Int64), MapVal::Scalar(s)) => {
                encode_scalar_tagged(2, ProtoScalarKind::Int64, *s, true, &mut entry_buf)?;
            }
            (ProtoFieldType::Scalar(ProtoScalarKind::Double), MapVal::Float(f)) => {
                encode_scalar_tagged(
                    2,
                    ProtoScalarKind::Double,
                    f.to_bits(),
                    true,
                    &mut entry_buf,
                )?;
            }
            (ProtoFieldType::Scalar(ProtoScalarKind::Bool), MapVal::Bool(b)) => {
                encode_scalar_tagged(2, ProtoScalarKind::Bool, u64::from(*b), true, &mut entry_buf)?;
            }
            (ProtoFieldType::Enum(eid), MapVal::Scalar(s)) => {
                let wire_v = map_vm_enum_to_wire(schema, *eid, *s)?;
                if wire_v != 0 {
                    encode_tag(&mut entry_buf, 2, WIRE_VARINT);
                    encode_varint(&mut entry_buf, wire_v);
                }
            }
            (_, MapVal::Obj(obj)) => {
                let synthetic = ProtoField {
                    name: String::new(),
                    tag: 2,
                    optional: false,
                    ty: val_ty.clone(),
                    slot_idx: 0,
                    is_scalar_slot: false,
                };
                encode_obj_field_value(schema, &synthetic, obj.resolved(), &mut entry_buf, depth)?;
            }
            _ => return Err(ProtoError::new("mismatched map value type")),
        }

        encode_bytes(out, tag, &entry_buf);
    }
    Ok(())
}

// ── Decoding ────────────────────────────────────────────────────────────────

enum DecodedListAcc {
    Int(Vec<i64>),
    Float(Vec<f64>),
    Obj(Vec<Obj>),
}

impl DecodedListAcc {
    fn new(ty: &ProtoFieldType) -> Self {
        match ty {
            ProtoFieldType::Scalar(ProtoScalarKind::Int64) => Self::Int(Vec::new()),
            ProtoFieldType::Scalar(ProtoScalarKind::Double) => Self::Float(Vec::new()),
            _ => Self::Obj(Vec::new()),
        }
    }

    fn into_obj(self) -> Obj {
        match self {
            Self::Int(v) => Obj::List(ListStorage::Int(Arc::new(v))),
            Self::Float(v) => Obj::List(ListStorage::Float(Arc::new(v))),
            Self::Obj(v) => Obj::List(ListStorage::Obj(Arc::new(v))),
        }
    }
}

fn default_struct_obj(
    schema: &ProtoSchema,
    msg: &ProtoMessage,
    depth: usize,
) -> Result<StructData, ProtoError> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::new("protobuf schema default depth overflow"));
    }
    let mut s = StructData::new(msg.schema_id, msg.scalar_len, msg.obj_len);
    for field in &msg.fields {
        if field.is_scalar_slot {
            if let ProtoFieldType::Enum(eid) = &field.ty {
                s.set_scalar(field.slot_idx as usize, default_vm_enum_idx(schema, *eid)?);
            }
            continue;
        }
        if field.optional {
            s.set_obj(field.slot_idx as usize, Obj::Empty);
            continue;
        }
        let def_obj = match &field.ty {
            ProtoFieldType::Scalar(ProtoScalarKind::String) => Obj::str(""),
            ProtoFieldType::Scalar(ProtoScalarKind::Bytes) => Obj::Bytes(Arc::new(Vec::new())),
            ProtoFieldType::Scalar(_) | ProtoFieldType::Enum(_) => Obj::Empty,
            ProtoFieldType::Message(sub_id) => {
                let sub_msg = &schema.messages[*sub_id as usize];
                Obj::Record(Arc::new(default_struct_obj(schema, sub_msg, depth + 1)?))
            }
            ProtoFieldType::Oneof(_) => Obj::Empty,
            ProtoFieldType::List(elem_ty) => DecodedListAcc::new(elem_ty).into_obj(),
            ProtoFieldType::Map { .. } => Obj::Map(Arc::new(OrderedMap::new())),
        };
        s.set_obj(field.slot_idx as usize, def_obj);
    }
    Ok(s)
}

fn default_vm_enum_idx(schema: &ProtoSchema, eid: u32) -> Result<u64, ProtoError> {
    let uenum = schema
        .enums
        .get(eid as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf enum id"))?;
    uenum
        .variants
        .iter()
        .find(|v| v.tag == 0)
        .or_else(|| uenum.variants.first())
        .map(|v| v.vm_variant_idx)
        .ok_or_else(|| ProtoError::new(format!("enum '{}' has no variants", uenum.name)))
}

fn map_wire_to_vm_enum(schema: &ProtoSchema, eid: u32, raw_varint: u64) -> Result<u64, ProtoError> {
    let tag = raw_varint as i64 as i32;
    let uenum = schema
        .enums
        .get(eid as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf enum id"))?;
    uenum
        .variants
        .iter()
        .find(|v| v.tag == tag)
        .map(|v| v.vm_variant_idx)
        .ok_or_else(|| {
            ProtoError::new(format!("unknown variant tag {} for enum '{}'", tag, uenum.name))
        })
}

fn decode_scalar_from_raw(
    sk: ProtoScalarKind,
    raw: WireRaw<'_>,
) -> Result<(Option<u64>, Option<Obj>), ProtoError> {
    match (sk, raw) {
        (ProtoScalarKind::Int64, WireRaw::Varint(v)) => Ok((Some(v), None)),
        (ProtoScalarKind::Bool, WireRaw::Varint(v)) => Ok((Some(u64::from(v != 0)), None)),
        (ProtoScalarKind::Double, WireRaw::Fixed64(v)) => {
            if !f64::from_bits(v).is_finite() {
                // Keep finite vs non-finite as exact bits per IEEE 754 wire semantics.
            }
            Ok((Some(v), None))
        }
        (ProtoScalarKind::Double, WireRaw::Fixed32(v)) => {
            let f = f64::from(f32::from_bits(v));
            Ok((Some(f.to_bits()), None))
        }
        (ProtoScalarKind::String, WireRaw::Bytes(b)) => {
            let s = std::str::from_utf8(b)
                .map_err(|_| ProtoError::new("protobuf string field is not valid UTF-8"))?;
            Ok((None, Some(Obj::str(s))))
        }
        (ProtoScalarKind::Bytes, WireRaw::Bytes(b)) => {
            Ok((None, Some(Obj::Bytes(Arc::new(b.to_vec())))))
        }
        (_, other) => Err(ProtoError::new(format!(
            "unexpected protobuf wire type '{}' for scalar field",
            other.wire_name()
        ))),
    }
}

fn box_scalar(sk: ProtoScalarKind, bits: u64) -> Obj {
    match sk {
        ProtoScalarKind::Int64 => Obj::boxed_int(bits as i64),
        ProtoScalarKind::Double => Obj::boxed_float(bits),
        ProtoScalarKind::Bool => Obj::boxed_bool(bits != 0),
        _ => Obj::Empty,
    }
}

fn decode_oneof(
    schema: &ProtoSchema,
    oid: u32,
    bytes: &[u8],
    depth: usize,
) -> Result<Option<Obj>, ProtoError> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::new("protobuf oneof exceeds max depth"));
    }
    let oneof = schema
        .oneofs
        .get(oid as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf oneof id"))?;
    let mut reader = WireReader::new(bytes);
    let mut selected: Option<Obj> = None;
    while !reader.is_done() {
        let (tag, raw) = reader.read_field()?;
        if let Some(case) = oneof.cases.iter().find(|c| c.tag == tag) {
            let WireRaw::Bytes(payload) = raw else {
                return Err(ProtoError::new(format!(
                    "expected length-delimited message for oneof case '{}'",
                    case.variant_name
                )));
            };
            selected = Some(decode_message(schema, case.message_id, payload, depth + 1)?);
        }
    }
    Ok(selected)
}

fn decode_list_entry(
    schema: &ProtoSchema,
    elem_ty: &ProtoFieldType,
    raw: WireRaw<'_>,
    acc: &mut DecodedListAcc,
    depth: usize,
) -> Result<(), ProtoError> {
    match (elem_ty, acc, raw) {
        (ProtoFieldType::Scalar(ProtoScalarKind::Int64), DecodedListAcc::Int(v), WireRaw::Varint(x)) => {
            v.push(x as i64);
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Int64), DecodedListAcc::Int(v), WireRaw::Bytes(b)) => {
            for x in decode_packed_varints(b)? {
                v.push(x as i64);
            }
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Double), DecodedListAcc::Float(v), WireRaw::Fixed64(x)) => {
            v.push(f64::from_bits(x));
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Double), DecodedListAcc::Float(v), WireRaw::Fixed32(x)) => {
            v.push(f64::from(f32::from_bits(x)));
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Double), DecodedListAcc::Float(v), WireRaw::Bytes(b)) => {
            for bits in decode_packed_fixed64(b)? {
                v.push(f64::from_bits(bits));
            }
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Bool), DecodedListAcc::Obj(v), WireRaw::Varint(x)) => {
            v.push(Obj::boxed_bool(x != 0));
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Bool), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            for x in decode_packed_varints(b)? {
                v.push(Obj::boxed_bool(x != 0));
            }
            Ok(())
        }
        (ProtoFieldType::Enum(eid), DecodedListAcc::Obj(v), WireRaw::Varint(x)) => {
            let vm_idx = map_wire_to_vm_enum(schema, *eid, x)?;
            v.push(Obj::boxed_int(vm_idx as i64));
            Ok(())
        }
        (ProtoFieldType::Enum(eid), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            for x in decode_packed_varints(b)? {
                let vm_idx = map_wire_to_vm_enum(schema, *eid, x)?;
                v.push(Obj::boxed_int(vm_idx as i64));
            }
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::String), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            let s = std::str::from_utf8(b)
                .map_err(|_| ProtoError::new("protobuf repeated string is not valid UTF-8"))?;
            v.push(Obj::str(s));
            Ok(())
        }
        (ProtoFieldType::Scalar(ProtoScalarKind::Bytes), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            v.push(Obj::Bytes(Arc::new(b.to_vec())));
            Ok(())
        }
        (ProtoFieldType::Message(sub_id), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            v.push(decode_message(schema, *sub_id, b, depth + 1)?);
            Ok(())
        }
        (ProtoFieldType::Oneof(oid), DecodedListAcc::Obj(v), WireRaw::Bytes(b)) => {
            let some_var = decode_oneof(schema, *oid, b, depth + 1)?.ok_or_else(|| {
                ProtoError::new("repeated data-enum entry missing active variant")
            })?;
            v.push(some_var);
            Ok(())
        }
        _ => Err(ProtoError::new(format!(
            "unexpected wire type '{}' in repeated field",
            raw.wire_name()
        ))),
    }
}

fn default_map_key(key_ty: ProtoMapKey) -> MapKey {
    match key_ty {
        ProtoMapKey::String => MapKey::Str(Arc::new(VmString::from(String::new()))),
        ProtoMapKey::Int64 => MapKey::Int(0),
        ProtoMapKey::Bool => MapKey::Bool(false),
    }
}

fn default_map_val(schema: &ProtoSchema, val_ty: &ProtoFieldType, depth: usize) -> Result<MapVal, ProtoError> {
    match val_ty {
        ProtoFieldType::Scalar(ProtoScalarKind::Int64) => Ok(MapVal::Scalar(0)),
        ProtoFieldType::Scalar(ProtoScalarKind::Double) => Ok(MapVal::Float(0.0)),
        ProtoFieldType::Scalar(ProtoScalarKind::Bool) => Ok(MapVal::Bool(false)),
        ProtoFieldType::Scalar(ProtoScalarKind::String) => Ok(MapVal::Obj(Obj::str(""))),
        ProtoFieldType::Scalar(ProtoScalarKind::Bytes) => {
            Ok(MapVal::Obj(Obj::Bytes(Arc::new(Vec::new()))))
        }
        ProtoFieldType::Enum(eid) => Ok(MapVal::Scalar(default_vm_enum_idx(schema, *eid)?)),
        ProtoFieldType::Message(sub_id) => {
            let sub_msg = &schema.messages[*sub_id as usize];
            Ok(MapVal::Obj(Obj::Record(Arc::new(default_struct_obj(
                schema,
                sub_msg,
                depth + 1,
            )?))))
        }
        ProtoFieldType::Oneof(_) | ProtoFieldType::List(_) | ProtoFieldType::Map { .. } => {
            Err(ProtoError::new("unsupported protobuf map value type"))
        }
    }
}

fn decode_map_entry(
    schema: &ProtoSchema,
    key_ty: ProtoMapKey,
    val_ty: &ProtoFieldType,
    bytes: &[u8],
    map: &mut OrderedMap,
    depth: usize,
) -> Result<(), ProtoError> {
    let mut reader = WireReader::new(bytes);
    let mut k = default_map_key(key_ty);
    let mut v = default_map_val(schema, val_ty, depth)?;
    while !reader.is_done() {
        let (tag, raw) = reader.read_field()?;
        match tag {
            1 => {
                k = match (key_ty, raw) {
                    (ProtoMapKey::String, WireRaw::Bytes(b)) => {
                        let s = std::str::from_utf8(b).map_err(|_| {
                            ProtoError::new("protobuf map key string is not valid UTF-8")
                        })?;
                        MapKey::Str(Arc::new(VmString::from(s.to_string())))
                    }
                    (ProtoMapKey::Int64, WireRaw::Varint(n)) => MapKey::Int(n as i64),
                    (ProtoMapKey::Bool, WireRaw::Varint(n)) => MapKey::Bool(n != 0),
                    _ => return Err(ProtoError::new("invalid protobuf map key wire type")),
                };
            }
            2 => {
                v = match (val_ty, raw) {
                    (ProtoFieldType::Scalar(ProtoScalarKind::Int64), WireRaw::Varint(n)) => {
                        MapVal::Scalar(n)
                    }
                    (ProtoFieldType::Scalar(ProtoScalarKind::Double), WireRaw::Fixed64(bits)) => {
                        MapVal::Float(f64::from_bits(bits))
                    }
                    (ProtoFieldType::Scalar(ProtoScalarKind::Double), WireRaw::Fixed32(bits)) => {
                        MapVal::Float(f64::from(f32::from_bits(bits)))
                    }
                    (ProtoFieldType::Scalar(ProtoScalarKind::Bool), WireRaw::Varint(n)) => {
                        MapVal::Bool(n != 0)
                    }
                    (ProtoFieldType::Scalar(ProtoScalarKind::String), WireRaw::Bytes(b)) => {
                        let s = std::str::from_utf8(b).map_err(|_| {
                            ProtoError::new("protobuf map value string is not valid UTF-8")
                        })?;
                        MapVal::Obj(Obj::str(s))
                    }
                    (ProtoFieldType::Scalar(ProtoScalarKind::Bytes), WireRaw::Bytes(b)) => {
                        MapVal::Obj(Obj::Bytes(Arc::new(b.to_vec())))
                    }
                    (ProtoFieldType::Enum(eid), WireRaw::Varint(n)) => {
                        MapVal::Scalar(map_wire_to_vm_enum(schema, *eid, n)?)
                    }
                    (ProtoFieldType::Message(sub_id), WireRaw::Bytes(b)) => {
                        MapVal::Obj(decode_message(schema, *sub_id, b, depth + 1)?)
                    }
                    _ => return Err(ProtoError::new("invalid protobuf map value wire type")),
                };
            }
            _ => {}
        }
    }
    map.set(k, v);
    Ok(())
}

fn decode_message(
    schema: &ProtoSchema,
    msg_id: u32,
    bytes: &[u8],
    depth: usize,
) -> Result<Obj, ProtoError> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::new("protobuf nesting exceeds max depth"));
    }
    let msg = schema
        .messages
        .get(msg_id as usize)
        .ok_or_else(|| ProtoError::new("invalid protobuf message id"))?;
    if msg.is_empty {
        let mut reader = WireReader::new(bytes);
        while !reader.is_done() {
            let _ = reader.read_field()?;
        }
        return Ok(Obj::Empty);
    }
    if msg.is_wrapper {
        return decode_wrapper_message(schema, msg, bytes, depth);
    }

    let mut out = default_struct_obj(schema, msg, depth)?;
    let mut lists: Vec<Option<DecodedListAcc>> = msg.fields.iter().map(|_| None).collect();
    let mut maps: Vec<Option<OrderedMap>> = msg.fields.iter().map(|_| None).collect();
    let mut oneof_seen: Vec<bool> = vec![false; msg.fields.len()];
    // For nested messages occurring multiple times on the wire, proto3 merges fields:
    // keeping a per-field raw byte buffer list or re-decoding merges cleanly by feeding slices.
    let mut msg_accum: Vec<Option<Vec<u8>>> = vec![None; msg.fields.len()];

    let mut reader = WireReader::new(bytes);
    while !reader.is_done() {
        let (tag, raw) = reader.read_field()?;
        let Some((fidx, field)) = msg
            .fields
            .iter()
            .enumerate()
            .find(|(_, f)| f.tag == tag)
        else {
            continue; // skip unknown fields
        };
        match &field.ty {
            ProtoFieldType::Scalar(sk) => {
                let (scalar_v, obj_v) = decode_scalar_from_raw(*sk, raw)?;
                if field.is_scalar_slot {
                    out.set_scalar(field.slot_idx as usize, scalar_v.unwrap_or(0));
                } else if field.optional {
                    let o = match obj_v {
                        Some(obj) => obj,
                        None => box_scalar(*sk, scalar_v.unwrap_or(0)),
                    };
                    out.set_obj(field.slot_idx as usize, o);
                } else {
                    out.set_obj(field.slot_idx as usize, obj_v.unwrap_or(Obj::Empty));
                }
            }
            ProtoFieldType::Enum(eid) => {
                let WireRaw::Varint(raw_v) = raw else {
                    return Err(ProtoError::new(format!(
                        "expected varint for enum field '{}'",
                        field.name
                    )));
                };
                let vm_idx = map_wire_to_vm_enum(schema, *eid, raw_v)?;
                if field.is_scalar_slot {
                    out.set_scalar(field.slot_idx as usize, vm_idx);
                } else {
                    out.set_obj(field.slot_idx as usize, Obj::boxed_int(vm_idx as i64));
                }
            }
            ProtoFieldType::Message(_) => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new(format!(
                        "expected length-delimited message for field '{}'",
                        field.name
                    )));
                };
                if let Some(prev) = &mut msg_accum[fidx] {
                    prev.extend_from_slice(b);
                } else {
                    msg_accum[fidx] = Some(b.to_vec());
                }
            }
            ProtoFieldType::Oneof(oid) => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new(format!(
                        "expected length-delimited message for data-enum field '{}'",
                        field.name
                    )));
                };
                if let Some(v) = decode_oneof(schema, *oid, b, depth + 1)? {
                    out.set_obj(field.slot_idx as usize, v);
                    oneof_seen[fidx] = true;
                }
            }
            ProtoFieldType::List(elem_ty) => {
                let acc = lists[fidx].get_or_insert_with(|| DecodedListAcc::new(elem_ty));
                decode_list_entry(schema, elem_ty, raw, acc, depth)?;
            }
            ProtoFieldType::Map { key, value } => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new(format!(
                        "expected length-delimited entry for map field '{}'",
                        field.name
                    )));
                };
                let m = maps[fidx].get_or_insert_with(OrderedMap::new);
                decode_map_entry(schema, *key, value, b, m, depth)?;
            }
        }
    }

    for (fidx, field) in msg.fields.iter().enumerate() {
        if let ProtoFieldType::Message(sub_id) = field.ty {
            if let Some(raw_bytes) = msg_accum[fidx].take() {
                out.set_obj(
                    field.slot_idx as usize,
                    decode_message(schema, sub_id, &raw_bytes, depth + 1)?,
                );
            }
        } else if let Some(acc) = lists[fidx].take() {
            out.set_obj(field.slot_idx as usize, acc.into_obj());
        } else if let Some(m) = maps[fidx].take() {
            out.set_obj(field.slot_idx as usize, Obj::Map(Arc::new(m)));
        } else if matches!(field.ty, ProtoFieldType::Oneof(_)) && !field.optional && !oneof_seen[fidx] {
            return Err(ProtoError::new(format!(
                "missing required data-enum field '{}'",
                field.name
            )));
        }
    }
    let _ = decode_packed_fixed32;
    Ok(Obj::Record(Arc::new(out)))
}

fn decode_wrapper_message(
    schema: &ProtoSchema,
    msg: &ProtoMessage,
    bytes: &[u8],
    depth: usize,
) -> Result<Obj, ProtoError> {
    let field = msg
        .fields
        .first()
        .ok_or_else(|| ProtoError::new("wrapper message missing value field"))?;
    let mut scalar_val: Option<u64> = None;
    let mut obj_val: Option<Obj> = match &field.ty {
        ProtoFieldType::Scalar(ProtoScalarKind::String) => Some(Obj::str("")),
        ProtoFieldType::Scalar(ProtoScalarKind::Bytes) => Some(Obj::Bytes(Arc::new(Vec::new()))),
        ProtoFieldType::Scalar(sk) => {
            scalar_val = Some(0);
            Some(box_scalar(*sk, 0))
        }
        ProtoFieldType::Enum(eid) => {
            let d = default_vm_enum_idx(schema, *eid)?;
            scalar_val = Some(d);
            Some(Obj::boxed_int(d as i64))
        }
        _ => None,
    };
    let mut list_acc: Option<DecodedListAcc> = None;
    let mut map_acc: Option<OrderedMap> = None;

    let mut reader = WireReader::new(bytes);
    while !reader.is_done() {
        let (tag, raw) = reader.read_field()?;
        if tag != field.tag {
            continue;
        }
        match &field.ty {
            ProtoFieldType::Scalar(sk) => {
                let (sv, ov) = decode_scalar_from_raw(*sk, raw)?;
                if let Some(b) = sv {
                    scalar_val = Some(b);
                    obj_val = Some(box_scalar(*sk, b));
                } else if let Some(o) = ov {
                    obj_val = Some(o);
                }
            }
            ProtoFieldType::Enum(eid) => {
                let WireRaw::Varint(raw_v) = raw else {
                    return Err(ProtoError::new("expected varint for enum wrapper"));
                };
                let vm_idx = map_wire_to_vm_enum(schema, *eid, raw_v)?;
                scalar_val = Some(vm_idx);
                obj_val = Some(Obj::boxed_int(vm_idx as i64));
            }
            ProtoFieldType::List(elem_ty) => {
                let acc = list_acc.get_or_insert_with(|| DecodedListAcc::new(elem_ty));
                decode_list_entry(schema, elem_ty, raw, acc, depth)?;
            }
            ProtoFieldType::Map { key, value } => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new("expected length-delimited map entry"));
                };
                let m = map_acc.get_or_insert_with(OrderedMap::new);
                decode_map_entry(schema, *key, value, b, m, depth)?;
            }
            ProtoFieldType::Message(sub_id) => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new("expected length-delimited message"));
                };
                obj_val = Some(decode_message(schema, *sub_id, b, depth + 1)?);
            }
            ProtoFieldType::Oneof(oid) => {
                let WireRaw::Bytes(b) = raw else {
                    return Err(ProtoError::new("expected length-delimited oneof"));
                };
                obj_val = decode_oneof(schema, *oid, b, depth + 1)?;
            }
        }
    }
    let _ = scalar_val;
    if let Some(acc) = list_acc {
        return Ok(acc.into_obj());
    }
    if let Some(m) = map_acc {
        return Ok(Obj::Map(Arc::new(m)));
    }
    Ok(obj_val.unwrap_or_else(|| match &field.ty {
        ProtoFieldType::List(elem_ty) => DecodedListAcc::new(elem_ty).into_obj(),
        ProtoFieldType::Map { .. } => Obj::Map(Arc::new(OrderedMap::new())),
        _ => Obj::Empty,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::schema::{
        ProtoEnumVariant, ProtoOneof, ProtoOneofCase, ProtoUnitEnum,
    };

    #[test]
    fn codec_roundtrips_struct_optional_list_map_enum_and_oneof() {
        let schema = ProtoSchema {
            messages: vec![
                // 0: Item
                ProtoMessage {
                    name: "Item".to_string(),
                    schema_id: 100,
                    scalar_len: 3, // id, score, active
                    obj_len: 5,    // name, tags, meta, opt_note, event
                    fields: vec![
                        ProtoField {
                            name: "id".to_string(),
                            tag: 1,
                            optional: false,
                            ty: ProtoFieldType::Scalar(ProtoScalarKind::Int64),
                            slot_idx: 0,
                            is_scalar_slot: true,
                        },
                        ProtoField {
                            name: "score".to_string(),
                            tag: 2,
                            optional: false,
                            ty: ProtoFieldType::Scalar(ProtoScalarKind::Double),
                            slot_idx: 1,
                            is_scalar_slot: true,
                        },
                        ProtoField {
                            name: "active".to_string(),
                            tag: 3,
                            optional: false,
                            ty: ProtoFieldType::Scalar(ProtoScalarKind::Bool),
                            slot_idx: 2,
                            is_scalar_slot: true,
                        },
                        ProtoField {
                            name: "name".to_string(),
                            tag: 4,
                            optional: false,
                            ty: ProtoFieldType::Scalar(ProtoScalarKind::String),
                            slot_idx: 0,
                            is_scalar_slot: false,
                        },
                        ProtoField {
                            name: "tags".to_string(),
                            tag: 5,
                            optional: false,
                            ty: ProtoFieldType::List(Box::new(ProtoFieldType::Scalar(
                                ProtoScalarKind::Int64,
                            ))),
                            slot_idx: 1,
                            is_scalar_slot: false,
                        },
                        ProtoField {
                            name: "meta".to_string(),
                            tag: 6,
                            optional: false,
                            ty: ProtoFieldType::Map {
                                key: ProtoMapKey::String,
                                value: Box::new(ProtoFieldType::Scalar(ProtoScalarKind::String)),
                            },
                            slot_idx: 2,
                            is_scalar_slot: false,
                        },
                        ProtoField {
                            name: "opt_note".to_string(),
                            tag: 7,
                            optional: true,
                            ty: ProtoFieldType::Scalar(ProtoScalarKind::String),
                            slot_idx: 3,
                            is_scalar_slot: false,
                        },
                        ProtoField {
                            name: "event".to_string(),
                            tag: 8,
                            optional: true,
                            ty: ProtoFieldType::Oneof(0),
                            slot_idx: 4,
                            is_scalar_slot: false,
                        },
                    ],
                    reserved_tags: Vec::new(),
                    reserved_names: Vec::new(),
                    is_wrapper: false,
                    is_empty: false,
                },
                // 1: EvCreated
                ProtoMessage {
                    name: "EvCreated".to_string(),
                    schema_id: 101,
                    scalar_len: 1,
                    obj_len: 0,
                    fields: vec![ProtoField {
                        name: "ts".to_string(),
                        tag: 1,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::Int64),
                        slot_idx: 0,
                        is_scalar_slot: true,
                    }],
                    reserved_tags: Vec::new(),
                    reserved_names: Vec::new(),
                    is_wrapper: false,
                    is_empty: false,
                },
            ],
            enums: vec![ProtoUnitEnum {
                name: "Color".to_string(),
                variants: vec![ProtoEnumVariant {
                    name: "RED".to_string(),
                    tag: 0,
                    vm_variant_idx: 0,
                }],
                reserved_tags: Vec::new(),
                reserved_names: Vec::new(),
            }],
            oneofs: vec![ProtoOneof {
                name: "Ev".to_string(),
                field_name: "variant".to_string(),
                cases: vec![ProtoOneofCase {
                    field_name: "created".to_string(),
                    variant_name: "Created".to_string(),
                    tag: 1,
                    schema_id: 101,
                    message_id: 1,
                }],
                reserved_tags: Vec::new(),
                reserved_names: Vec::new(),
            }],
        };

        let mut ev = StructData::new(101, 1, 0);
        ev.set_scalar(0, 999);

        let mut map = OrderedMap::new();
        map.set(
            MapKey::Str(Arc::new(VmString::from("k"))),
            MapVal::Obj(Obj::str("v")),
        );

        let mut item = StructData::new(100, 3, 5);
        item.set_scalar(0, 42);
        item.set_scalar(1, 3.5f64.to_bits());
        item.set_scalar(2, 1);
        item.set_obj(0, Obj::str("hello"));
        item.set_obj(1, Obj::List(ListStorage::Int(Arc::new(vec![10, 20]))));
        item.set_obj(2, Obj::Map(Arc::new(map)));
        item.set_obj(3, Obj::Empty);
        item.set_obj(4, Obj::Record(Arc::new(ev)));

        let encoded = encode_obj(&schema, 0, &Obj::Record(Arc::new(item))).unwrap();
        let decoded = decode_obj(&schema, 0, &encoded).unwrap();
        let Obj::Record(dec) = decoded else {
            panic!("expected struct");
        };
        assert_eq!(dec.get_scalar(0), 42);
        assert_eq!(f64::from_bits(dec.get_scalar(1)), 3.5);
        assert_eq!(dec.get_scalar(2), 1);
        assert_eq!(dec.get_obj(0).format_obj(), "hello");
        assert!(matches!(dec.get_obj(3), Obj::Empty));
        let Obj::Record(dec_ev) = dec.get_obj(4) else {
            panic!("expected oneof variant");
        };
        assert_eq!(dec_ev.schema_id, 101);
        assert_eq!(dec_ev.get_scalar(0), 999);
    }

    #[test]
    fn defaults_omitted_proto3_fields_and_skips_unknown_fields() {
        let schema = ProtoSchema {
            messages: vec![ProtoMessage {
                name: "Ping".to_string(),
                schema_id: 200,
                scalar_len: 1,
                obj_len: 1,
                fields: vec![
                    ProtoField {
                        name: "n".to_string(),
                        tag: 1,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::Int64),
                        slot_idx: 0,
                        is_scalar_slot: true,
                    },
                    ProtoField {
                        name: "msg".to_string(),
                        tag: 2,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::String),
                        slot_idx: 0,
                        is_scalar_slot: false,
                    },
                ],
                reserved_tags: Vec::new(),
                reserved_names: Vec::new(),
                is_wrapper: false,
                is_empty: false,
            }],
            enums: Vec::new(),
            oneofs: Vec::new(),
        };

        // Unknown field 99 varint 7
        let mut raw = Vec::new();
        encode_tag(&mut raw, 99, WIRE_VARINT);
        encode_varint(&mut raw, 7);

        let Obj::Record(rec) = decode_obj(&schema, 0, &raw).unwrap() else {
            panic!("expected Ping");
        };
        assert_eq!(rec.get_scalar(0), 0);
        assert_eq!(rec.get_obj(0).format_obj(), "");
    }
}
