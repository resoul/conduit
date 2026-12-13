#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::proto::codec::decode_obj;
use conduit::proto::schema::{
    ProtoEnumVariant, ProtoField, ProtoFieldType, ProtoMapKey, ProtoMessage, ProtoOneof,
    ProtoOneofCase, ProtoScalarKind, ProtoSchema, ProtoUnitEnum,
};
use conduit::proto::wire::{
    MAX_DEPTH, WireRaw, WireReader, decode_packed_fixed32, decode_packed_fixed64,
    decode_packed_varints,
};

fn fuzz_schema() -> ProtoSchema {
    ProtoSchema {
        messages: vec![
            ProtoMessage {
                name: "Msg".to_string(),
                schema_id: 1,
                scalar_len: 4,
                obj_len: 5,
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
                        name: "val".to_string(),
                        tag: 2,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::Double),
                        slot_idx: 1,
                        is_scalar_slot: true,
                    },
                    ProtoField {
                        name: "flag".to_string(),
                        tag: 3,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::Bool),
                        slot_idx: 2,
                        is_scalar_slot: true,
                    },
                    ProtoField {
                        name: "kind".to_string(),
                        tag: 4,
                        optional: false,
                        ty: ProtoFieldType::Enum(0),
                        slot_idx: 3,
                        is_scalar_slot: true,
                    },
                    ProtoField {
                        name: "text".to_string(),
                        tag: 5,
                        optional: false,
                        ty: ProtoFieldType::Scalar(ProtoScalarKind::String),
                        slot_idx: 0,
                        is_scalar_slot: false,
                    },
                    ProtoField {
                        name: "nums".to_string(),
                        tag: 6,
                        optional: false,
                        ty: ProtoFieldType::List(Box::new(ProtoFieldType::Scalar(
                            ProtoScalarKind::Int64,
                        ))),
                        slot_idx: 1,
                        is_scalar_slot: false,
                    },
                    ProtoField {
                        name: "labels".to_string(),
                        tag: 7,
                        optional: false,
                        ty: ProtoFieldType::Map {
                            key: ProtoMapKey::String,
                            value: Box::new(ProtoFieldType::Scalar(ProtoScalarKind::String)),
                        },
                        slot_idx: 2,
                        is_scalar_slot: false,
                    },
                    ProtoField {
                        name: "nested".to_string(),
                        tag: 8,
                        optional: true,
                        ty: ProtoFieldType::Message(0),
                        slot_idx: 3,
                        is_scalar_slot: false,
                    },
                    ProtoField {
                        name: "ev".to_string(),
                        tag: 9,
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
            ProtoMessage {
                name: "Ping".to_string(),
                schema_id: 2,
                scalar_len: 1,
                obj_len: 0,
                fields: vec![ProtoField {
                    name: "seq".to_string(),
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
            name: "Kind".to_string(),
            variants: vec![
                ProtoEnumVariant {
                    name: "ZERO".to_string(),
                    tag: 0,
                    vm_variant_idx: 0,
                },
                ProtoEnumVariant {
                    name: "ONE".to_string(),
                    tag: 1,
                    vm_variant_idx: 1,
                },
            ],
            reserved_tags: Vec::new(),
            reserved_names: Vec::new(),
        }],
        oneofs: vec![ProtoOneof {
            name: "Ev".to_string(),
            field_name: "variant".to_string(),
            cases: vec![ProtoOneofCase {
                field_name: "ping".to_string(),
                variant_name: "Ping".to_string(),
                tag: 1,
                schema_id: 2,
                message_id: 1,
            }],
            reserved_tags: Vec::new(),
            reserved_names: Vec::new(),
        }],
    }
}

fuzz_target!(|data: &[u8]| {
    let mut reader = WireReader::new(data);
    while let Ok((_tag, raw)) = reader.read_field() {
        if let WireRaw::Bytes(b) = raw {
            let _ = decode_packed_varints(b);
            let _ = decode_packed_fixed32(b);
            let _ = decode_packed_fixed64(b);
            let mut inner = WireReader::new(b);
            let _ = inner.skip_field(2, MAX_DEPTH.min(4));
        }
    }

    let schema = fuzz_schema();
    let _ = decode_obj(&schema, 0, data);
});
