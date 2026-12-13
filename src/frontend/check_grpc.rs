use std::collections::{HashMap, HashSet};

use crate::frontend::ast::*;
use crate::frontend::check::{CheckedProgram, MethodMeta, format_check_err};
use crate::frontend::check_native::is_error_type;
use crate::frontend::lexer::Span;
use crate::frontend::types::{FuncSig, ModuleId, Type, TypeId};
use crate::native::grpc::{code_by_name, code_for_http};
use crate::proto::schema::{
    ProtoEnumVariant, ProtoField, ProtoFieldType, ProtoMapKey, ProtoMessage, ProtoOneof,
    ProtoOneofCase, ProtoScalarKind, ProtoSchema, ProtoUnitEnum, RpcMode,
};
use crate::proto::wire::MAX_FIELD_NUMBER;

#[derive(Debug, Clone)]
pub struct CheckedGrpcMethod {
    pub name: String,
    pub full_path: String,
    pub fn_name: String,
    pub mode: RpcMode,
    pub req_msg_id: u32,
    pub resp_msg_id: u32,
    pub has_ctx: bool,
    pub req_type_name: String,
    pub resp_type_name: String,
}

#[derive(Debug, Clone)]
pub struct CheckedGrpcService {
    pub name: String,
    pub package: String,
    pub methods: Vec<CheckedGrpcMethod>,
    pub schema: ProtoSchema,
    pub error_statuses: Vec<(u32, i32)>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedRpcShape {
    pub fn_name: String,
    pub mode: RpcMode,
    pub req_ty: Type,
    pub resp_ty: Type,
    pub fn_params: Vec<Type>,
    pub fn_return_ty: Type,
    pub param_defs: Vec<Param>,
    pub return_type_expr: Option<TypeExpr>,
    pub has_ctx: bool,
}

fn chan_of(inner: Type) -> Type {
    Type::Generic {
        type_id: TypeId::native("cdt.chan", "Chan"),
        type_args: vec![inner],
    }
}

fn is_grpc_context_ty(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Custom(TypeId {
            module: ModuleId::Native(m),
            name,
        }) if m == "cdt.grpc" && name == "Context"
    )
}

fn make_chan_type_expr(inner: TypeExpr) -> TypeExpr {
    TypeExpr::Generic {
        name: "Chan".to_string(),
        type_args: vec![inner],
    }
}

fn wrap_ret_stream_expr(te: &TypeExpr) -> TypeExpr {
    match te {
        TypeExpr::Union(alts) => TypeExpr::Union(
            alts.iter()
                .enumerate()
                .map(|(i, a)| if i == 0 { make_chan_type_expr(a.clone()) } else { a.clone() })
                .collect(),
        ),
        other => make_chan_type_expr(other.clone()),
    }
}

pub(crate) fn analyze_rpc_shape(
    svc_name: &str,
    m: &RpcMethodDef,
    checked: &mut CheckedProgram,
) -> Result<ResolvedRpcShape, String> {
    if m.params.len() > 2 {
        return Err(format!(
            "RPC '{}.{}' accepts at most 1 payload parameter plus optional trailing 'ctx: grpc.Context'",
            svc_name, m.name
        ));
    }

    let mut req_ty = Type::Void;
    let mut req_stream = false;
    let mut has_ctx = false;
    let mut fn_params = Vec::new();
    let mut param_defs = Vec::new();

    match m.params.len() {
        0 => {}
        1 => {
            let p0 = &m.params[0];
            let p0_ty = checked.resolve_type_mut(&p0.ty)?;
            if is_grpc_context_ty(&p0_ty) {
                if p0.is_stream {
                    return Err(format!(
                        "RPC '{}.{}' context parameter '{}' cannot be 'stream'",
                        svc_name, m.name, p0.name
                    ));
                }
                has_ctx = true;
                fn_params.push(p0_ty);
                param_defs.push(Param {
                    name: p0.name.clone(),
                    ty: p0.ty.clone(),
                    default: None,
                    span: p0.span,
                });
            } else {
                if p0.is_stream && p0_ty == Type::Void {
                    return Err(format!(
                        "RPC '{}.{}' stream request parameter cannot be Void",
                        svc_name, m.name
                    ));
                }
                req_ty = p0_ty.clone();
                req_stream = p0.is_stream;
                let actual_ty = if req_stream { chan_of(p0_ty) } else { p0_ty };
                let actual_expr = if req_stream {
                    make_chan_type_expr(p0.ty.clone())
                } else {
                    p0.ty.clone()
                };
                fn_params.push(actual_ty);
                param_defs.push(Param {
                    name: p0.name.clone(),
                    ty: actual_expr,
                    default: None,
                    span: p0.span,
                });
            }
        }
        2 => {
            let p0 = &m.params[0];
            let p1 = &m.params[1];
            let p0_ty = checked.resolve_type_mut(&p0.ty)?;
            let p1_ty = checked.resolve_type_mut(&p1.ty)?;
            if is_grpc_context_ty(&p0_ty) {
                return Err(format!(
                    "'grpc.Context' in '{}.{}' must be the last parameter",
                    svc_name, m.name
                ));
            }
            if !is_grpc_context_ty(&p1_ty) {
                return Err(format!(
                    "Second parameter '{}' in RPC '{}.{}' must have type 'grpc.Context', got {}",
                    p1.name, svc_name, m.name, p1_ty
                ));
            }
            if p1.is_stream {
                return Err(format!(
                    "RPC '{}.{}' context parameter '{}' cannot be 'stream'",
                    svc_name, m.name, p1.name
                ));
            }
            if p0.is_stream && p0_ty == Type::Void {
                return Err(format!(
                    "RPC '{}.{}' stream request parameter cannot be Void",
                    svc_name, m.name
                ));
            }
            req_ty = p0_ty.clone();
            req_stream = p0.is_stream;
            has_ctx = true;
            fn_params.push(if req_stream { chan_of(p0_ty) } else { p0_ty });
            fn_params.push(p1_ty);
            param_defs.push(Param {
                name: p0.name.clone(),
                ty: if req_stream {
                    make_chan_type_expr(p0.ty.clone())
                } else {
                    p0.ty.clone()
                },
                default: None,
                span: p0.span,
            });
            param_defs.push(Param {
                name: p1.name.clone(),
                ty: p1.ty.clone(),
                default: None,
                span: p1.span,
            });
        }
        _ => unreachable!(),
    }

    let raw_ret_ty = match &m.ret_type {
        Some(rt) => checked.resolve_type_mut(rt)?,
        None => Type::Void,
    };

    let (resp_ty, err_tys) = match &raw_ret_ty {
        Type::Union(alts) => {
            let mut non_errs = Vec::new();
            let mut errs = Vec::new();
            for alt in alts {
                if is_error_type(alt, checked) {
                    errs.push(alt.clone());
                } else {
                    non_errs.push(alt.clone());
                }
            }
            if non_errs.len() > 1 {
                return Err(format!(
                    "RPC '{}.{}' return union cannot contain multiple non-error types",
                    svc_name, m.name
                ));
            }
            let ok_ty = non_errs.into_iter().next().unwrap_or(Type::Void);
            (ok_ty, errs)
        }
        other => {
            if is_error_type(other, checked) {
                return Err(format!(
                    "RPC '{}.{}' return type cannot be a bare error '{}'",
                    svc_name, m.name, other
                ));
            }
            (other.clone(), Vec::new())
        }
    };

    if m.ret_stream && resp_ty == Type::Void {
        return Err(format!(
            "Streaming RPC '{}.{}' return type cannot be Void",
            svc_name, m.name
        ));
    }

    let fn_payload_ret = if m.ret_stream {
        chan_of(resp_ty.clone())
    } else {
        resp_ty.clone()
    };
    let fn_return_ty = if err_tys.is_empty() {
        fn_payload_ret
    } else {
        let mut all = Vec::with_capacity(1 + err_tys.len());
        all.push(fn_payload_ret);
        all.extend(err_tys);
        Type::union(all)
    };

    let return_type_expr = if m.ret_stream {
        m.ret_type.as_ref().map(wrap_ret_stream_expr)
    } else {
        m.ret_type.clone()
    };

    let mode = match (req_stream, m.ret_stream) {
        (false, false) => RpcMode::Unary,
        (false, true) => RpcMode::ServerStream,
        (true, false) => RpcMode::ClientStream,
        (true, true) => RpcMode::Bidi,
    };

    Ok(ResolvedRpcShape {
        fn_name: format!("__grpc_{}_{}", svc_name, m.name),
        mode,
        req_ty,
        resp_ty,
        fn_params,
        fn_return_ty,
        param_defs,
        return_type_expr,
        has_ctx,
    })
}

pub(crate) fn register_service_signatures(
    program: &Program,
    checked: &mut CheckedProgram,
) -> Result<(), String> {
    let mut seen_services = HashSet::new();
    for item in &program.items {
        let ItemKind::Service(svc) = &item.kind else {
            continue;
        };
        if !seen_services.insert(svc.name.clone()) {
            return Err(format!("Duplicate service '{}'", svc.name));
        }
        if checked.struct_by_name.contains_key(&svc.name)
            || checked.generic_structs.contains_key(&svc.name)
            || checked.enums.contains_key(&svc.name)
            || checked.data_enums.contains_key(&svc.name)
        {
            return Err(format!(
                "Service name '{}' conflicts with existing type",
                svc.name
            ));
        }
        let mut seen_methods = HashSet::new();
        for m in &svc.methods {
            if !seen_methods.insert(m.name.clone()) {
                return Err(format!(
                    "Duplicate rpc '{}' in service '{}'",
                    m.name, svc.name
                ));
            }
            let shape = analyze_rpc_shape(&svc.name, m, checked)?;
            if checked.generic_funcs.contains_key(&shape.fn_name)
                || checked.func_by_name.contains_key(&shape.fn_name)
            {
                return Err(format!("Duplicate RPC function '{}'", shape.fn_name));
            }
            let fid = checked.funcs.len() as u32;
            checked.func_by_name.insert(shape.fn_name.clone(), fid);
            let defaults = vec![None; shape.fn_params.len()];
            checked.funcs.push(FuncSig {
                name: shape.fn_name.clone(),
                params: shape.fn_params,
                defaults,
                return_type: shape.fn_return_ty,
            });
            checked.type_methods.insert(
                (svc.name.clone(), m.name.clone()),
                MethodMeta {
                    fn_name: shape.fn_name,
                    has_self: false,
                    impl_type_params: Vec::new(),
                    span: m.span,
                },
            );
        }
    }
    Ok(())
}

pub(crate) fn check_and_desugar_services(
    program: &mut Program,
    checked: &mut CheckedProgram,
    all_errors: &mut Vec<String>,
) {
    // Collect AST lookup maps for struct fields, enum variants, and item annotations.
    let mut struct_ast: HashMap<String, (Vec<FieldDef>, Vec<FieldAnnotation>, Span)> =
        HashMap::new();
    let mut enum_ast: HashMap<String, (Vec<EnumVariantDef>, Vec<FieldAnnotation>, Span)> =
        HashMap::new();
    let mut used_type_names: HashSet<String> = HashSet::new();
    for item in &program.items {
        match &item.kind {
            ItemKind::Struct {
                name,
                type_params,
                fields,
                ..
            } if type_params.is_empty() => {
                used_type_names.insert(name.clone());
                struct_ast.insert(
                    name.clone(),
                    (fields.clone(), item.annotations.clone(), item.span),
                );
            }
            ItemKind::Enum { name, variants } => {
                used_type_names.insert(name.clone());
                enum_ast.insert(
                    name.clone(),
                    (variants.clone(), item.annotations.clone(), item.span),
                );
            }
            ItemKind::Service(svc) => {
                used_type_names.insert(svc.name.clone());
            }
            ItemKind::Error { name, .. } => {
                used_type_names.insert(name.clone());
            }
            _ => {}
        }
    }

    let mut error_statuses: Vec<(u32, i32)> = Vec::new();
    for resolved in &checked.structs {
        if !checked.error_structs.contains(&resolved.name) {
            continue;
        }
        let code = if let Some(&explicit) = checked.grpc_status_by_error.get(&resolved.name) {
            explicit
        } else if let Some(&http) = checked.http_status_by_struct.get(&resolved.name) {
            code_for_http(i64::from(http))
        } else {
            crate::native::grpc::UNKNOWN
        };
        error_statuses.push((resolved.schema_id, code));
    }

    let mut global_method_paths = HashSet::new();
    let mut package_payloads = HashMap::new();
    let mut old_items = std::mem::take(&mut program.items);
    let mut new_items = Vec::with_capacity(old_items.len());

    for item in old_items.drain(..) {
        let source_file = item.source_file.clone();
        let item_span = item.span;
        let item_anns = item.annotations.clone();
        let ItemKind::Service(svc) = item.kind else {
            new_items.push(item);
            continue;
        };

        let package = match resolve_service_package(
            &svc.name,
            &item_anns,
            source_file.as_deref(),
        ) {
            Ok(p) => p,
            Err(e) => {
                all_errors.push(format_check_err(item_span, source_file.as_deref(), e));
                "conduit".to_string()
            }
        };

        let mut raw_shapes = Vec::with_capacity(svc.methods.len());
        for m in &svc.methods {
            raw_shapes.push(analyze_rpc_shape(&svc.name, m, checked));
        }

        let svc_name_owned = svc.name.clone();
        let mut builder = ProtoSchemaBuilder::new(
            checked,
            &struct_ast,
            &enum_ast,
            &used_type_names,
            &svc_name_owned,
        );

        let mut methods = Vec::with_capacity(svc.methods.len());
        for (m, shape_res) in svc.methods.into_iter().zip(raw_shapes) {
            let shape = match shape_res {
                Ok(s) => s,
                Err(e) => {
                    all_errors.push(format_check_err(m.span, source_file.as_deref(), e));
                    continue;
                }
            };
            let full_path = format!("/{}.{}/{}", package, svc.name, m.name);
            if !global_method_paths.insert(full_path.clone()) {
                all_errors.push(format_check_err(
                    m.span,
                    source_file.as_deref(),
                    format!("Duplicate gRPC method path '{}'", full_path),
                ));
            }
            let req_msg_id = match builder.build_rpc_endpoint_message(&m.name, true, &shape.req_ty)
            {
                Ok(id) => id,
                Err(e) => {
                    all_errors.push(format_check_err(m.span, source_file.as_deref(), e));
                    0
                }
            };
            let resp_msg_id =
                match builder.build_rpc_endpoint_message(&m.name, false, &shape.resp_ty) {
                    Ok(id) => id,
                    Err(e) => {
                        all_errors.push(format_check_err(m.span, source_file.as_deref(), e));
                        0
                    }
                };
            let req_type_name = type_short_name(&shape.req_ty);
            let resp_type_name = type_short_name(&shape.resp_ty);
            methods.push(CheckedGrpcMethod {
                name: m.name,
                full_path,
                fn_name: shape.fn_name.clone(),
                mode: shape.mode,
                req_msg_id,
                resp_msg_id,
                has_ctx: shape.has_ctx,
                req_type_name,
                resp_type_name,
            });
            new_items.push(Item {
                kind: ItemKind::Func {
                    name: shape.fn_name,
                    type_params: Vec::new(),
                    type_bounds: Vec::new(),
                    params: shape.param_defs,
                    return_type: shape.return_type_expr,
                    body: m.body,
                    is_validator: false,
                },
                span: m.span,
                is_exported: false,
                is_imported: item.is_imported,
                doc: None,
                annotations: Vec::new(),
                source_file: source_file.clone(),
            });
        }

        if let Err(e) = builder.check_non_optional_cycles() {
            all_errors.push(format_check_err(item_span, source_file.as_deref(), e));
        }

        let schema = std::mem::take(&mut builder.schema);
        drop(builder);
        for oneof in &schema.oneofs {
            for case in &oneof.cases {
                let name = &schema.messages[case.message_id as usize].name;
                let key = (package.clone(), name.clone());
                if let Some(previous) = package_payloads.insert(key, case.schema_id)
                    && previous != case.schema_id
                {
                    all_errors.push(format_check_err(
                        item_span, source_file.as_deref(),
                        format!("Generated protobuf payload '{name}' collides in package '{package}'"),
                    ));
                }
            }
        }
        checked.grpc_services.push(CheckedGrpcService {
            name: svc.name,
            package,
            methods,
            schema,
            error_statuses: error_statuses.clone(),
        });
    }

    program.items = new_items;
}

fn type_short_name(ty: &Type) -> String {
    match ty {
        Type::Custom(tid) => tid.name.clone(),
        other => other.to_string(),
    }
}

fn resolve_service_package(
    svc_name: &str,
    anns: &[FieldAnnotation],
    source_file: Option<&str>,
) -> Result<String, String> {
    let mut pkg_override: Option<String> = None;
    for ann in anns {
        match ann.target.as_str() {
            "proto.package" => {
                if pkg_override.is_some() {
                    return Err(format!("Duplicate @proto.package on service '{}'", svc_name));
                }
                let [Expr {
                    kind: ExprKind::String(pkg),
                    ..
                }] = ann.args.as_slice()
                else {
                    return Err(format!(
                        "@proto.package on service '{}' expects a single String literal",
                        svc_name
                    ));
                };
                if !is_valid_proto_package(pkg) {
                    return Err(format!(
                        "Invalid @proto.package('{}') on service '{}'",
                        pkg, svc_name
                    ));
                }
                pkg_override = Some(pkg.clone());
            }
            other => {
                return Err(format!(
                    "Unsupported annotation '@{}' on service '{}'",
                    other, svc_name
                ));
            }
        }
    }
    if let Some(pkg) = pkg_override {
        return Ok(pkg);
    }
    Ok(default_package_from_source(source_file))
}

fn default_package_from_source(source_file: Option<&str>) -> String {
    let Some(path) = source_file else {
        return "conduit".to_string();
    };
    let p = std::path::Path::new(path);
    let no_ext = p.with_extension("");
    let mut segs = Vec::new();
    for comp in no_ext.components() {
        if let std::path::Component::Normal(os) = comp {
            let raw = os.to_string_lossy();
            let sanitized: String = raw
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                .collect();
            if !sanitized.is_empty() {
                if sanitized.as_bytes()[0].is_ascii_digit() {
                    segs.push(format!("p_{}", sanitized));
                } else {
                    segs.push(sanitized);
                }
            }
        }
    }
    if segs.is_empty() {
        "conduit".to_string()
    } else {
        segs.join(".")
    }
}

fn is_valid_proto_package(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.split('.').all(|seg| {
            !seg.is_empty()
                && (seg.as_bytes()[0].is_ascii_alphabetic() || seg.as_bytes()[0] == b'_')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

pub(crate) fn parse_grpc_status_annotation(
    err_name: &str,
    ann: &FieldAnnotation,
) -> Result<i32, String> {
    let [Expr {
        kind: ExprKind::String(status_name),
        ..
    }] = ann.args.as_slice()
    else {
        return Err(format!(
            "@grpc.status on '{}' expects a single string status name (e.g. \"NOT_FOUND\")",
            err_name
        ));
    };
    code_by_name(status_name).ok_or_else(|| {
        format!(
            "Unknown @grpc.status('{}') on error '{}'",
            status_name, err_name
        )
    })
}

type ReservedItems = (Vec<(u32, u32)>, Vec<String>);

fn parse_reserved_annotations(
    owner: &str,
    anns: &[FieldAnnotation],
) -> Result<ReservedItems, String> {
    let mut tags = Vec::new();
    let mut names = Vec::new();
    for ann in anns {
        if ann.target != "proto.reserved" {
            continue;
        }
        if ann.args.is_empty() {
            return Err(format!(
                "@proto.reserved on '{}' requires at least one tag number, range string, or field name",
                owner
            ));
        }
        for arg in &ann.args {
            match &arg.kind {
                ExprKind::Int(n) => {
                    if *n <= 0 || *n > i64::from(MAX_FIELD_NUMBER) {
                        return Err(format!(
                            "@proto.reserved tag {} on '{}' out of valid range 1..={}",
                            n, owner, MAX_FIELD_NUMBER
                        ));
                    }
                    let u = *n as u32;
                    tags.push((u, u));
                }
                ExprKind::String(s) => {
                    if let Some((a_str, b_str)) = s.split_once("..") {
                        let start: u32 = a_str.trim().parse().map_err(|_| {
                            format!("Invalid @proto.reserved range '{}' on '{}'", s, owner)
                        })?;
                        let end: u32 = b_str.trim().parse().map_err(|_| {
                            format!("Invalid @proto.reserved range '{}' on '{}'", s, owner)
                        })?;
                        if start == 0 || end > MAX_FIELD_NUMBER || start > end {
                            return Err(format!(
                                "Invalid @proto.reserved range '{}' on '{}'",
                                s, owner
                            ));
                        }
                        tags.push((start, end));
                    } else if !s.is_empty() {
                        names.push(s.clone());
                    } else {
                        return Err(format!("Empty reserved name on '{}'", owner));
                    }
                }
                _ => {
                    return Err(format!(
                        "@proto.reserved on '{}' expects integer tags or string names/ranges",
                        owner
                    ));
                }
            }
        }
    }
    Ok((tags, names))
}

fn tag_in_reserved(tag: u32, reserved: &[(u32, u32)]) -> bool {
    reserved.iter().any(|&(a, b)| tag >= a && tag <= b)
}

fn extract_proto_tag(
    owner: &str,
    anns: &[FieldAnnotation],
    allow_zero: bool,
) -> Result<u32, String> {
    let mut found: Option<u32> = None;
    for ann in anns {
        if ann.target != "proto.tag" {
            continue;
        }
        if found.is_some() {
            return Err(format!("Duplicate @proto.tag annotation on '{}'", owner));
        }
        let [Expr {
            kind: ExprKind::Int(n),
            ..
        }] = ann.args.as_slice()
        else {
            return Err(format!(
                "@proto.tag on '{}' expects a single integer literal",
                owner
            ));
        };
        let min = if allow_zero { 0 } else { 1 };
        if *n < min || *n > i64::from(MAX_FIELD_NUMBER) {
            return Err(format!(
                "@proto.tag({}) on '{}' must be between {} and {}",
                n, owner, min, MAX_FIELD_NUMBER
            ));
        }
        if (19_000..=19_999).contains(n) {
            return Err(format!(
                "@proto.tag({}) on '{}' falls in reserved protobuf range 19000..=19999",
                n, owner
            ));
        }
        found = Some(*n as u32);
    }
    found.ok_or_else(|| format!("Missing required @proto.tag(n) on '{}'", owner))
}

struct ProtoSchemaBuilder<'a> {
    checked: &'a CheckedProgram,
    struct_ast: &'a HashMap<String, (Vec<FieldDef>, Vec<FieldAnnotation>, Span)>,
    enum_ast: &'a HashMap<String, (Vec<EnumVariantDef>, Vec<FieldAnnotation>, Span)>,
    used_type_names: &'a HashSet<String>,
    service_name: &'a str,
    schema: ProtoSchema,
    empty_msg_id: Option<u32>,
    msg_ids: HashMap<String, u32>,
    enum_ids: HashMap<String, u32>,
    oneof_ids: HashMap<String, u32>,
    synthesized_wrapper_names: HashSet<String>,
}

impl<'a> ProtoSchemaBuilder<'a> {
    fn new(
        checked: &'a CheckedProgram,
        struct_ast: &'a HashMap<String, (Vec<FieldDef>, Vec<FieldAnnotation>, Span)>,
        enum_ast: &'a HashMap<String, (Vec<EnumVariantDef>, Vec<FieldAnnotation>, Span)>,
        used_type_names: &'a HashSet<String>,
        service_name: &'a str,
    ) -> Self {
        Self {
            checked,
            struct_ast,
            enum_ast,
            used_type_names,
            service_name,
            schema: ProtoSchema::default(),
            empty_msg_id: None,
            msg_ids: HashMap::new(),
            enum_ids: HashMap::new(),
            oneof_ids: HashMap::new(),
            synthesized_wrapper_names: HashSet::new(),
        }
    }

    fn empty_message_id(&mut self) -> u32 {
        if let Some(id) = self.empty_msg_id {
            return id;
        }
        let id = self.schema.messages.len() as u32;
        self.schema.messages.push(ProtoMessage {
            name: "Empty".to_string(),
            schema_id: u32::MAX,
            scalar_len: 0,
            obj_len: 0,
            fields: Vec::new(),
            reserved_tags: Vec::new(),
            reserved_names: Vec::new(),
            is_wrapper: false,
            is_empty: true,
        });
        self.empty_msg_id = Some(id);
        id
    }

    fn build_rpc_endpoint_message(
        &mut self,
        rpc_name: &str,
        is_req: bool,
        ty: &Type,
    ) -> Result<u32, String> {
        match ty {
            Type::Void => Ok(self.empty_message_id()),
            Type::Custom(tid)
                if tid.module == ModuleId::Program
                    && self.checked.struct_by_name.contains_key(&tid.name)
                    && !self.checked.mono_struct_args.contains_key(&tid.name) =>
            {
                self.build_struct_message(&tid.name)
            }
            other => {
                if matches!(other, Type::Optional(_)) {
                    return Err(format!(
                        "RPC '{}.{}' cannot use top-level optional type {}",
                        self.service_name, rpc_name, other
                    ));
                }
                let fty = self.convert_non_optional_field_type(
                    other,
                    &format!("{}.{}", self.service_name, rpc_name),
                    false,
                )?;
                let suffix = if is_req { "Request" } else { "Response" };
                let wrapper_name = format!("{}{}{}", self.service_name, capitalize(rpc_name), suffix);
                if self.used_type_names.contains(&wrapper_name)
                    || !self.synthesized_wrapper_names.insert(wrapper_name.clone())
                {
                    return Err(format!(
                        "Generated protobuf wrapper message '{}' collides with an existing type",
                        wrapper_name
                    ));
                }
                let id = self.schema.messages.len() as u32;
                let is_scalar = matches!(
                    fty,
                    ProtoFieldType::Scalar(
                        ProtoScalarKind::Int64 | ProtoScalarKind::Double | ProtoScalarKind::Bool
                    ) | ProtoFieldType::Enum(_)
                );
                self.schema.messages.push(ProtoMessage {
                    name: wrapper_name,
                    schema_id: u32::MAX,
                    scalar_len: u16::from(is_scalar),
                    obj_len: u16::from(!is_scalar),
                    fields: vec![ProtoField {
                        name: "value".to_string(),
                        tag: 1,
                        optional: false,
                        ty: fty,
                        slot_idx: 0,
                        is_scalar_slot: is_scalar,
                    }],
                    reserved_tags: Vec::new(),
                    reserved_names: Vec::new(),
                    is_wrapper: true,
                    is_empty: false,
                });
                Ok(id)
            }
        }
    }

    fn build_struct_message(&mut self, name: &str) -> Result<u32, String> {
        if let Some(&id) = self.msg_ids.get(name) {
            return Ok(id);
        }
        if self.checked.mono_struct_args.contains_key(name)
            || self.checked.generic_structs.contains_key(name)
        {
            return Err(format!(
                "Generic struct '{}' is not allowed in RPC signatures or reachable protobuf schemas",
                name
            ));
        }
        let sid = *self
            .checked
            .struct_by_name
            .get(name)
            .ok_or_else(|| format!("Unknown struct '{}' in protobuf schema", name))?;
        let resolved = &self.checked.structs[sid];
        let (ast_fields, item_anns, _) = self
            .struct_ast
            .get(name)
            .ok_or_else(|| format!("Struct '{}' definition missing for protobuf schema", name))?;

        let (reserved_tags, reserved_names) = parse_reserved_annotations(name, item_anns)?;

        // Reserve slot so recursive messages can reference `id` safely.
        let id = self.schema.messages.len() as u32;
        self.msg_ids.insert(name.to_string(), id);
        self.schema.messages.push(ProtoMessage {
            name: name.to_string(),
            schema_id: resolved.schema_id,
            scalar_len: resolved.scalar_len,
            obj_len: resolved.obj_len,
            fields: Vec::new(),
            reserved_tags: reserved_tags.clone(),
            reserved_names: reserved_names.clone(),
            is_wrapper: false,
            is_empty: false,
        });

        let mut seen_tags = HashSet::new();
        let mut proto_fields = Vec::with_capacity(resolved.fields.len());
        for (rf, af) in resolved.fields.iter().zip(ast_fields.iter()) {
            let owner = format!("{}.{}", name, rf.name);
            let tag = extract_proto_tag(&owner, &af.annotations, false)?;
            if !seen_tags.insert(tag) {
                return Err(format!(
                    "Duplicate @proto.tag({}) in struct '{}'",
                    tag, name
                ));
            }
            if tag_in_reserved(tag, &reserved_tags) {
                return Err(format!(
                    "@proto.tag({}) on '{}' collides with @proto.reserved on '{}'",
                    tag, owner, name
                ));
            }
            if reserved_names.contains(&rf.name) {
                return Err(format!(
                    "Field name '{}' collides with @proto.reserved on '{}'",
                    rf.name, name
                ));
            }
            let (optional, inner_ty) = match &rf.ty {
                Type::Optional(inner) => (true, (**inner).clone()),
                other => (false, other.clone()),
            };
            if optional && matches!(inner_ty, Type::List(_) | Type::Map(_, _)) {
                return Err(format!(
                    "Protobuf field '{}' cannot be optional List or Map ({})",
                    owner, rf.ty
                ));
            }
            let fty = self.convert_non_optional_field_type(&inner_ty, &owner, false)?;
            proto_fields.push(ProtoField {
                name: rf.name.clone(),
                tag,
                optional,
                ty: fty,
                slot_idx: rf.slot_idx,
                is_scalar_slot: rf.is_scalar,
            });
        }

        self.schema.messages[id as usize].fields = proto_fields;
        Ok(id)
    }

    fn build_unit_enum(&mut self, name: &str) -> Result<u32, String> {
        if let Some(&id) = self.enum_ids.get(name) {
            return Ok(id);
        }
        let (ast_vars, item_anns, _) = self
            .enum_ast
            .get(name)
            .ok_or_else(|| format!("Unknown enum '{}' in protobuf schema", name))?;
        let (reserved_tags, reserved_names) = parse_reserved_annotations(name, item_anns)?;

        let id = self.schema.enums.len() as u32;
        self.enum_ids.insert(name.to_string(), id);

        let mut seen_tags = HashSet::new();
        let mut variants = Vec::with_capacity(ast_vars.len());
        let mut has_zero = false;
        for (vm_idx, v) in ast_vars.iter().enumerate() {
            let owner = format!("{}.{}", name, v.name);
            let tag = extract_proto_tag(&owner, &v.annotations, true)?;
            if !seen_tags.insert(tag) {
                return Err(format!("Duplicate @proto.tag({}) in enum '{}'", tag, name));
            }
            if tag_in_reserved(tag, &reserved_tags) {
                return Err(format!(
                    "@proto.tag({}) on '{}' collides with @proto.reserved",
                    tag, owner
                ));
            }
            if tag == 0 {
                has_zero = true;
            }
            let proto_var_name = format!("{}_{}", name.to_ascii_uppercase(), v.name);
            variants.push(ProtoEnumVariant {
                name: proto_var_name,
                tag: tag as i32,
                vm_variant_idx: vm_idx as u64,
            });
        }
        if !has_zero {
            return Err(format!(
                "Proto3 enum '{}' must declare a variant with @proto.tag(0)",
                name
            ));
        }

        self.schema.enums.push(ProtoUnitEnum {
            name: name.to_string(),
            variants,
            reserved_tags,
            reserved_names,
        });
        Ok(id)
    }

    fn build_data_enum_oneof(&mut self, name: &str) -> Result<u32, String> {
        if let Some(&id) = self.oneof_ids.get(name) {
            return Ok(id);
        }
        let dvars = self
            .checked
            .data_enums
            .get(name)
            .ok_or_else(|| format!("Unknown data enum '{}'", name))?;
        let (ast_vars, item_anns, _) = self
            .enum_ast
            .get(name)
            .ok_or_else(|| format!("Enum '{}' AST missing", name))?;
        let (reserved_tags, reserved_names) = parse_reserved_annotations(name, item_anns)?;

        let id = self.schema.oneofs.len() as u32;
        self.oneof_ids.insert(name.to_string(), id);
        self.schema.oneofs.push(ProtoOneof {
            name: name.to_string(),
            field_name: "variant".to_string(),
            cases: Vec::new(),
            reserved_tags: reserved_tags.clone(),
            reserved_names: reserved_names.clone(),
        });

        let mut seen_tags = HashSet::new();
        let mut cases = Vec::with_capacity(ast_vars.len());
        for (vast, dv) in ast_vars.iter().zip(dvars.iter()) {
            let owner = format!("{}.{}", name, vast.name);
            let tag = extract_proto_tag(&owner, &vast.annotations, false)?;
            if !seen_tags.insert(tag) {
                return Err(format!(
                    "Duplicate @proto.tag({}) in data enum '{}'",
                    tag, name
                ));
            }
            if tag_in_reserved(tag, &reserved_tags) {
                return Err(format!(
                    "@proto.tag({}) on '{}' collides with @proto.reserved",
                    tag, owner
                ));
            }
            // Go reserves Enum_Variant for the generated oneof field wrapper.
            let var_msg_name = format!("{}{}Payload", name, vast.name);
            if self.used_type_names.contains(&var_msg_name)
                || !self.synthesized_wrapper_names.insert(var_msg_name.clone())
            {
                return Err(format!(
                    "Generated protobuf payload '{}' collides with an existing type",
                    var_msg_name
                ));
            }
            let sid = self.checked.struct_by_name[&dv.struct_name];
            let resolved_var = &self.checked.structs[sid];

            let var_msg_id = self.schema.messages.len() as u32;
            self.schema.messages.push(ProtoMessage {
                name: var_msg_name.clone(),
                schema_id: resolved_var.schema_id,
                scalar_len: resolved_var.scalar_len,
                obj_len: resolved_var.obj_len,
                fields: Vec::new(),
                reserved_tags: Vec::new(),
                reserved_names: Vec::new(),
                is_wrapper: false,
                is_empty: false,
            });

            let mut v_seen_tags = HashSet::new();
            let mut v_fields = Vec::with_capacity(resolved_var.fields.len());
            for (rf, af) in resolved_var.fields.iter().zip(vast.fields.iter()) {
                let fowner = format!("{}.{}.{}", name, vast.name, rf.name);
                let ftag = extract_proto_tag(&fowner, &af.annotations, false)?;
                if !v_seen_tags.insert(ftag) {
                    return Err(format!(
                        "Duplicate @proto.tag({}) in variant '{}.{}'",
                        ftag, name, vast.name
                    ));
                }
                let (optional, inner_ty) = match &rf.ty {
                    Type::Optional(inner) => (true, (**inner).clone()),
                    other => (false, other.clone()),
                };
                if optional && matches!(inner_ty, Type::List(_) | Type::Map(_, _)) {
                    return Err(format!(
                        "Protobuf field '{}' cannot be optional List or Map",
                        fowner
                    ));
                }
                let fty = self.convert_non_optional_field_type(&inner_ty, &fowner, false)?;
                v_fields.push(ProtoField {
                    name: rf.name.clone(),
                    tag: ftag,
                    optional,
                    ty: fty,
                    slot_idx: rf.slot_idx,
                    is_scalar_slot: rf.is_scalar,
                });
            }
            self.schema.messages[var_msg_id as usize].fields = v_fields;
            cases.push(ProtoOneofCase {
                field_name: vast.name.to_ascii_lowercase(),
                variant_name: vast.name.clone(),
                tag,
                schema_id: resolved_var.schema_id,
                message_id: var_msg_id,
            });
        }

        self.schema.oneofs[id as usize].cases = cases;
        Ok(id)
    }

    fn convert_non_optional_field_type(
        &mut self,
        ty: &Type,
        owner: &str,
        in_map_or_list: bool,
    ) -> Result<ProtoFieldType, String> {
        match ty {
            Type::Int => Ok(ProtoFieldType::Scalar(ProtoScalarKind::Int64)),
            Type::Float => Ok(ProtoFieldType::Scalar(ProtoScalarKind::Double)),
            Type::Bool => Ok(ProtoFieldType::Scalar(ProtoScalarKind::Bool)),
            Type::String => Ok(ProtoFieldType::Scalar(ProtoScalarKind::String)),
            Type::Bytes => Ok(ProtoFieldType::Scalar(ProtoScalarKind::Bytes)),
            Type::Enum(ename) => {
                let id = self.build_unit_enum(ename)?;
                Ok(ProtoFieldType::Enum(id))
            }
            Type::DataEnum(ename) => {
                if in_map_or_list {
                    // Lists of data enums are supported; Map values of data enum are rejected above.
                }
                let id = self.build_data_enum_oneof(ename)?;
                Ok(ProtoFieldType::Oneof(id))
            }
            Type::Custom(tid) if tid.module == ModuleId::Program => {
                if self.checked.mono_struct_args.contains_key(&tid.name)
                    || self.checked.generic_structs.contains_key(&tid.name)
                {
                    return Err(format!(
                        "Generic type '{}' is not allowed in RPC protobuf schema ('{}')",
                        tid.name, owner
                    ));
                }
                if self.checked.struct_by_name.contains_key(&tid.name) {
                    let id = self.build_struct_message(&tid.name)?;
                    Ok(ProtoFieldType::Message(id))
                } else {
                    Err(format!(
                        "Unsupported type '{}' in RPC protobuf schema ('{}')",
                        ty, owner
                    ))
                }
            }
            Type::Generic { type_id, .. } => Err(format!(
                "Generic type '{}' is not allowed in RPC protobuf schema ('{}')",
                type_id.name, owner
            )),
            Type::List(inner) => {
                if in_map_or_list {
                    return Err(format!(
                        "Nested collections are not supported in protobuf ('{}': {})",
                        owner, ty
                    ));
                }
                if matches!(inner.as_ref(), Type::Optional(_)) {
                    return Err(format!(
                        "List of optionals '[T?]' is not supported in protobuf ('{}')",
                        owner
                    ));
                }
                let elem_ty = self.convert_non_optional_field_type(inner, owner, true)?;
                Ok(ProtoFieldType::List(Box::new(elem_ty)))
            }
            Type::Map(k, v) => {
                if in_map_or_list {
                    return Err(format!(
                        "Maps cannot be nested inside lists or maps in protobuf ('{}')",
                        owner
                    ));
                }
                let map_key = match k.as_ref() {
                    Type::String => ProtoMapKey::String,
                    Type::Int => ProtoMapKey::Int64,
                    Type::Bool => ProtoMapKey::Bool,
                    other => {
                        return Err(format!(
                            "Protobuf map key '{}' must be String, Int, or Bool (got {})",
                            owner, other
                        ));
                    }
                };
                if matches!(v.as_ref(), Type::Optional(_) | Type::List(_) | Type::Map(_, _)) {
                    return Err(format!(
                        "Protobuf map value '{}' cannot be Optional, List, or Map ({})",
                        owner, v
                    ));
                }
                if matches!(v.as_ref(), Type::DataEnum(_)) {
                    return Err(format!(
                        "Protobuf map value '{}' cannot be a data enum ({})",
                        owner, v
                    ));
                }
                let val_ty = self.convert_non_optional_field_type(v, owner, true)?;
                Ok(ProtoFieldType::Map {
                    key: map_key,
                    value: Box::new(val_ty),
                })
            }
            other => Err(format!(
                "Type '{}' is not supported in gRPC/protobuf schema ('{}')",
                other, owner
            )),
        }
    }

    fn check_non_optional_cycles(&self) -> Result<(), String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum State {
            Visiting,
            Visited,
        }
        fn dfs(
            msg_id: u32,
            schema: &ProtoSchema,
            states: &mut [Option<State>],
        ) -> Result<(), String> {
            match states[msg_id as usize] {
                Some(State::Visiting) => {
                    return Err(format!(
                        "Message '{}' contains non-optional infinite recursion; make at least one link optional '?' or a list",
                        schema.messages[msg_id as usize].name
                    ));
                }
                Some(State::Visited) => return Ok(()),
                None => {}
            }
            states[msg_id as usize] = Some(State::Visiting);
            for f in &schema.messages[msg_id as usize].fields {
                if f.optional {
                    continue;
                }
                if let ProtoFieldType::Message(sub_id) = f.ty {
                    dfs(sub_id, schema, states)?;
                }
            }
            states[msg_id as usize] = Some(State::Visited);
            Ok(())
        }
        let mut states = vec![None; self.schema.messages.len()];
        for id in 0..self.schema.messages.len() {
            dfs(id as u32, &self.schema, &mut states)?;
        }
        Ok(())
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}
