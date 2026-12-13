use std::collections::BTreeSet;
use std::fmt::Write;

use crate::proto::schema::{
    GrpcServicePlan, ProtoFieldType, ProtoMapKey, ProtoScalarKind, ProtoSchema,
};

pub fn render_proto_packages(services: &[GrpcServicePlan]) -> Vec<(String, String)> {
    if services.is_empty() {
        return Vec::new();
    }
    // Group services deterministically by package name.
    let mut packages: Vec<String> = Vec::new();
    for svc in services {
        if !packages.contains(&svc.package) {
            packages.push(svc.package.clone());
        }
    }
    let mut rendered_files = Vec::with_capacity(packages.len());
    for pkg in packages {
        let pkg_services: Vec<&GrpcServicePlan> =
            services.iter().filter(|s| s.package == pkg).collect();
        let text = render_package_proto(&pkg, &pkg_services);
        rendered_files.push((pkg, text));
    }
    rendered_files
}

pub fn render_proto_files(services: &[GrpcServicePlan]) -> String {
    let mut rendered_files = render_proto_packages(services);
    if rendered_files.is_empty() {
        return String::new();
    }
    if rendered_files.len() == 1 {
        return rendered_files.remove(0).1;
    }
    rendered_files
        .into_iter()
        .map(|(pkg, text)| format!("// ===== {}.proto =====\n{}", pkg, text))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn render_package_proto(package: &str, services: &[&GrpcServicePlan]) -> String {
    let mut out = String::new();
    out.push_str("syntax = \"proto3\";\n\n");
    if !package.is_empty() {
        let _ = writeln!(out, "package {};\n", package);
    }

    let uses_empty = services.iter().any(|s| {
        s.schema.messages.iter().any(|m| m.is_empty)
    });
    if uses_empty {
        out.push_str("import \"google/protobuf/empty.proto\";\n\n");
    }

    let mut rendered_enums = BTreeSet::new();
    let mut rendered_oneofs = BTreeSet::new();
    let mut rendered_msgs = BTreeSet::new();

    for svc in services {
        for e in &svc.schema.enums {
            if !rendered_enums.insert(e.name.clone()) {
                continue;
            }
            let _ = writeln!(out, "enum {} {{", e.name);
            render_reserved(&mut out, &e.reserved_tags, &e.reserved_names);
            let mut vars = e.variants.clone();
            vars.sort_by_key(|v| (v.tag, v.name.clone()));
            for v in vars {
                let _ = writeln!(out, "  {} = {};", v.name, v.tag);
            }
            out.push_str("}\n\n");
        }

        for o in &svc.schema.oneofs {
            if !rendered_oneofs.insert(o.name.clone()) {
                continue;
            }
            let _ = writeln!(out, "message {} {{", o.name);
            render_reserved(&mut out, &o.reserved_tags, &o.reserved_names);
            let _ = writeln!(out, "  oneof {} {{", o.field_name);
            let mut cases = o.cases.clone();
            cases.sort_by_key(|c| c.tag);
            for c in cases {
                let msg_name = &svc.schema.messages[c.message_id as usize].name;
                let _ = writeln!(out, "    {} {} = {};", msg_name, c.field_name, c.tag);
            }
            out.push_str("  }\n}\n\n");
        }

        for m in &svc.schema.messages {
            if m.is_empty || !rendered_msgs.insert(m.name.clone()) {
                continue;
            }
            let _ = writeln!(out, "message {} {{", m.name);
            render_reserved(&mut out, &m.reserved_tags, &m.reserved_names);
            let mut fields = m.fields.clone();
            fields.sort_by_key(|f| f.tag);
            for f in fields {
                let opt = if f.optional && !matches!(f.ty, ProtoFieldType::List(_) | ProtoFieldType::Map { .. }) {
                    "optional "
                } else {
                    ""
                };
                let ty_str = render_field_type(&svc.schema, &f.ty);
                let _ = writeln!(out, "  {}{} {} = {};", opt, ty_str, f.name, f.tag);
            }
            out.push_str("}\n\n");
        }
    }

    for svc in services {
        let _ = writeln!(out, "service {} {{", svc.name);
        for m in &svc.methods {
            let req_stream = if m.mode.req_is_stream() { "stream " } else { "" };
            let resp_stream = if m.mode.resp_is_stream() { "stream " } else { "" };
            let req_name = msg_proto_name(&svc.schema, m.req_msg_id);
            let resp_name = msg_proto_name(&svc.schema, m.resp_msg_id);
            let _ = writeln!(
                out,
                "  rpc {}({}{}) returns ({}{});",
                m.name, req_stream, req_name, resp_stream, resp_name
            );
        }
        out.push_str("}\n\n");
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn msg_proto_name(schema: &ProtoSchema, msg_id: u32) -> &str {
    let m = &schema.messages[msg_id as usize];
    if m.is_empty {
        "google.protobuf.Empty"
    } else {
        &m.name
    }
}

fn render_reserved(out: &mut String, tags: &[(u32, u32)], names: &[String]) {
    if !tags.is_empty() {
        let parts: Vec<String> = tags
            .iter()
            .map(|(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{} to {}", a, b)
                }
            })
            .collect();
        let _ = writeln!(out, "  reserved {};", parts.join(", "));
    }
    if !names.is_empty() {
        let parts: Vec<String> = names.iter().map(|n| format!("\"{}\"", n)).collect();
        let _ = writeln!(out, "  reserved {};", parts.join(", "));
    }
}

fn render_field_type(schema: &ProtoSchema, ty: &ProtoFieldType) -> String {
    match ty {
        ProtoFieldType::Scalar(ProtoScalarKind::Int64) => "int64".to_string(),
        ProtoFieldType::Scalar(ProtoScalarKind::Double) => "double".to_string(),
        ProtoFieldType::Scalar(ProtoScalarKind::Bool) => "bool".to_string(),
        ProtoFieldType::Scalar(ProtoScalarKind::String) => "string".to_string(),
        ProtoFieldType::Scalar(ProtoScalarKind::Bytes) => "bytes".to_string(),
        ProtoFieldType::Message(id) => schema.messages[*id as usize].name.clone(),
        ProtoFieldType::Enum(id) => schema.enums[*id as usize].name.clone(),
        ProtoFieldType::Oneof(id) => schema.oneofs[*id as usize].name.clone(),
        ProtoFieldType::List(inner) => format!("repeated {}", render_field_type(schema, inner)),
        ProtoFieldType::Map { key, value } => {
            let k = match key {
                ProtoMapKey::String => "string",
                ProtoMapKey::Int64 => "int64",
                ProtoMapKey::Bool => "bool",
            };
            format!("map<{}, {}>", k, render_field_type(schema, value))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::schema::{
        GrpcMethodPlan, ProtoField, ProtoMessage, RpcMode,
    };

    #[test]
    fn renders_deterministic_proto3_with_empty_and_streaming() {
        let svc = GrpcServicePlan {
            name: "Ping".to_string(),
            package: "demo.v1".to_string(),
            methods: vec![GrpcMethodPlan {
                name: "watch".to_string(),
                full_path: "/demo.v1.Ping/watch".to_string(),
                func_id: 0,
                mode: RpcMode::ServerStream,
                req_msg_id: 0,
                resp_msg_id: 1,
                has_ctx: false,
                req_type_name: "Void".to_string(),
                resp_type_name: "Event".to_string(),
            }],
            schema: ProtoSchema {
                messages: vec![
                    ProtoMessage {
                        name: "Empty".to_string(),
                        schema_id: u32::MAX,
                        scalar_len: 0,
                        obj_len: 0,
                        fields: Vec::new(),
                        reserved_tags: Vec::new(),
                        reserved_names: Vec::new(),
                        is_wrapper: false,
                        is_empty: true,
                    },
                    ProtoMessage {
                        name: "Event".to_string(),
                        schema_id: 1,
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
                        reserved_tags: vec![(2, 2), (9, 11)],
                        reserved_names: vec!["legacy".to_string()],
                        is_wrapper: false,
                        is_empty: false,
                    },
                ],
                enums: Vec::new(),
                oneofs: Vec::new(),
            },
            error_statuses: Vec::new(),
        };

        let proto = render_proto_files(&[svc]);
        assert!(proto.contains("syntax = \"proto3\";"));
        assert!(proto.contains("package demo.v1;"));
        assert!(proto.contains("import \"google/protobuf/empty.proto\";"));
        assert!(proto.contains("reserved 2, 9 to 11;"));
        assert!(proto.contains("reserved \"legacy\";"));
        assert!(proto.contains("rpc watch(google.protobuf.Empty) returns (stream Event);"));
    }
}
