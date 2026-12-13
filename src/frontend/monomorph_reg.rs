use std::collections::{HashMap, HashSet};

use crate::frontend::ast::*;
use crate::frontend::check::{
    CheckedProgram, DataEnumVariant, MethodMeta, ResolvedInterfaceMethod, type_to_json_type,
};
use crate::frontend::monomorph::{GenericFuncTemplate, GenericStructTemplate, type_key_for_concrete};
use crate::frontend::monomorph_subst::{
    resolve_type_expr_with_scope, subst_block, subst_type_expr,
};
use crate::frontend::reachability::expand_program_aliases;
use crate::frontend::types::{FuncSig, ResolvedField, ResolvedStruct, Type};
use crate::native::{StructFieldDef, StructSchema};

pub(crate) fn check_unique_type_params(type_params: &[String]) -> Result<(), String> {
    let mut seen = HashSet::new();
    for tp in type_params {
        if !seen.insert(tp.as_str()) {
            return Err(format!("Duplicate type parameter '{}'", tp));
        }
    }
    Ok(())
}

pub(crate) fn register_program_types(
    program: &mut Program,
    checked: &mut CheckedProgram,
) -> Result<(), String> {
    let mut struct_defs: Vec<(usize, String, Vec<FieldDef>)> = Vec::new();
    let mut enum_tags: HashMap<usize, String> = HashMap::new();
    let mut aliases: HashMap<String, TypeExpr> = HashMap::new();
    for item in &program.items {
        match &item.kind {
            ItemKind::Struct { name, type_params, type_bounds, fields } => {
                if let Some(doc) = &item.doc {
                    checked.struct_abouts.insert(name.clone(), doc.clone());
                }
                if !type_params.is_empty() {
                    check_unique_type_params(type_params)?;
                    if checked.struct_by_name.contains_key(name)
                        || checked
                            .generic_structs
                            .insert(
                                name.clone(),
                                GenericStructTemplate {
                                    name: name.clone(),
                                    type_params: type_params.clone(),
                                    type_bounds: type_bounds.clone(),
                                    fields: fields.clone(),
                                },
                            )
                            .is_some()
                    {
                        return Err(format!("Duplicate struct '{}'", name));
                    }
                } else {
                    if checked.generic_structs.contains_key(name) {
                        return Err(format!("Duplicate struct '{}'", name));
                    }
                    let id = struct_defs.len();
                    if checked.struct_by_name.insert(name.clone(), id).is_some() {
                        return Err(format!("Duplicate struct '{}'", name));
                    }
                    struct_defs.push((id, name.clone(), fields.clone()));
                }
            }
            ItemKind::Error { name, fields } => {
                if checked.generic_structs.contains_key(name) {
                    return Err(format!("Duplicate struct '{}'", name));
                }
                let id = struct_defs.len();
                if checked.struct_by_name.insert(name.clone(), id).is_some() {
                    return Err(format!("Duplicate error type '{}'", name));
                }
                checked.error_structs.insert(name.clone());
                struct_defs.push((id, name.clone(), fields.clone()));
            }
            ItemKind::TypeAlias { name, target }
                if aliases.insert(name.clone(), target.clone()).is_some() =>
            {
                return Err(format!("Duplicate type alias '{}'", name));
            }
            ItemKind::Enum { name, variants } => {
                if checked.enums.contains_key(name)
                    || checked.data_enums.contains_key(name)
                    || checked.struct_by_name.contains_key(name)
                    || checked.generic_structs.contains_key(name)
                {
                    return Err(format!("Duplicate type '{}'", name));
                }
                let mut seen = HashSet::new();
                for v in variants {
                    if !seen.insert(v.name.clone()) {
                        return Err(format!("Duplicate variant '{}' in enum '{}'", v.name, name));
                    }
                    for f in &v.fields {
                        let eff = f.json_name.as_deref().unwrap_or(&f.name);
                        if f.name == "type" || eff == "type" {
                            return Err(format!(
                                "Field '{}' in enum variant '{}.{}' cannot use reserved name 'type'",
                                f.name, name, v.name
                            ));
                        }
                    }
                }
                if variants.iter().all(|v| v.fields.is_empty()) {
                    checked.enums.insert(
                        name.clone(),
                        variants.iter().map(|v| v.name.clone()).collect(),
                    );
                } else {
                    let mut dvars = Vec::with_capacity(variants.len());
                    for v in variants {
                        let sname = format!("__enum_{}__{}", name, v.name);
                        let id = struct_defs.len();
                        if checked.struct_by_name.insert(sname.clone(), id).is_some() {
                            return Err(format!("Duplicate synthetic enum variant '{}'", sname));
                        }
                        enum_tags.insert(id, v.name.clone());
                        struct_defs.push((id, sname.clone(), v.fields.clone()));
                        dvars.push(DataEnumVariant {
                            name: v.name.clone(),
                            struct_name: sname,
                            schema_id: id as u32,
                        });
                    }
                    checked.data_enums.insert(name.clone(), dvars);
                }
            }
            ItemKind::Interface { name, methods } => {
                if checked.interfaces.contains_key(name) {
                    return Err(format!("Duplicate interface '{}'", name));
                }
                let mut seen_methods = HashSet::new();
                let mut resolved_methods = Vec::with_capacity(methods.len());
                for m in methods {
                    if !seen_methods.insert(m.name.clone()) {
                        return Err(format!(
                            "Duplicate method '{}' in interface '{}'",
                            m.name, name
                        ));
                    }
                    resolved_methods.push(ResolvedInterfaceMethod {
                        name: m.name.clone(),
                        has_self: m.has_self,
                        params: m.params.iter().map(|p| p.ty.clone()).collect(),
                        return_type: m.return_type.clone(),
                        span: m.span,
                    });
                }
                checked.interface_spans.insert(name.clone(), item.span);
                checked.interfaces.insert(name.clone(), resolved_methods);
            }
            _ => {}
        }
    }

    for alias_name in aliases.keys() {
        if checked.struct_by_name.contains_key(alias_name)
            || checked.generic_structs.contains_key(alias_name)
        {
            return Err(format!("Duplicate type '{}'", alias_name));
        }
    }
    if !aliases.is_empty() {
        expand_program_aliases(program, &aliases)?;
        struct_defs.clear();
        for item in &program.items {
            match &item.kind {
                ItemKind::Struct { name, type_params, fields, .. } => {
                    if type_params.is_empty() {
                        let id = checked.struct_by_name[name];
                        struct_defs.push((id, name.clone(), fields.clone()));
                    } else if let Some(tmpl) = checked.generic_structs.get_mut(name) {
                        tmpl.fields = fields.clone();
                    }
                }
                ItemKind::Interface { name, methods } => {
                    let resolved_methods = methods
                        .iter()
                        .map(|m| ResolvedInterfaceMethod {
                            name: m.name.clone(),
                            has_self: m.has_self,
                            params: m.params.iter().map(|p| p.ty.clone()).collect(),
                            return_type: m.return_type.clone(),
                            span: m.span,
                        })
                        .collect();
                    checked.interfaces.insert(name.clone(), resolved_methods);
                }
                ItemKind::Error { name, fields } => {
                    let id = checked.struct_by_name[name];
                    struct_defs.push((id, name.clone(), fields.clone()));
                }
                ItemKind::Enum { name, variants } => {
                    if let Some(dvars) = checked.data_enums.get(name) {
                        for (v, dv) in variants.iter().zip(dvars.iter()) {
                            let id = checked.struct_by_name[&dv.struct_name];
                            struct_defs.push((id, dv.struct_name.clone(), v.fields.clone()));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for (id, name, _) in &struct_defs {
        checked.structs.push(ResolvedStruct {
            schema_id: *id as u32,
            name: name.clone(),
            db_table: None,
            fields: Vec::new(),
            scalar_len: 0,
            obj_len: 0,
        });
        checked
            .struct_schemas
            .push(StructSchema::new(*id as u32, name, Vec::new()));
    }
    for (id, name, fields) in &struct_defs {
        let mut resolved_fields = Vec::with_capacity(fields.len());
        let mut scalar_len: u16 = 0;
        let mut obj_len: u16 = 0;
        let mut schema_fields = Vec::with_capacity(fields.len());
        for f in fields {
            let ty = checked.resolve_type_mut(&f.ty)?;
            let is_scalar = ty.is_scalar();
            let slot_idx = if is_scalar {
                let s = scalar_len;
                scalar_len += 1;
                s
            } else {
                let o = obj_len;
                obj_len += 1;
                o
            };
            let json_name = f.json_name.clone().unwrap_or_else(|| f.name.clone());
            if let Some(jty) = type_to_json_type(&ty, checked) {
                schema_fields.push(StructFieldDef {
                    name: f.name.clone(),
                    json_name: json_name.clone(),
                    ty: jty,
                });
            }
            let mut env_name = None;
            for ann in &f.annotations {
                if ann.target != "env" {
                    continue;
                }
                if env_name.is_some() {
                    return Err(format!("Duplicate @env annotation on '{}.{}'", name, f.name));
                }
                env_name = Some(match ann.args.as_slice() {
                    [] => f.name.to_ascii_uppercase(),
                    [crate::frontend::ast::Expr {
                        kind: crate::frontend::ast::ExprKind::String(s),
                        ..
                    }] if !s.is_empty() => s.clone(),
                    _ => {
                        return Err(format!(
                            "@env on '{}.{}' expects 0 arguments or 1 non-empty String literal",
                            name, f.name
                        ));
                    }
                });
            }
            let cli_ann = f.annotations.iter().find(|ann| {
                (ann.target.starts_with("cli.") && ann.target != "cli.handler")
                    || matches!(ann.target.as_str(), "flag" | "opt" | "arg" | "rest" | "cmd" | "group")
            }).cloned();
            let cli_handler = f.annotations.iter().find_map(|ann| {
                if ann.target == "cli.handler"
                    && let Some(Expr { kind: ExprKind::Ident(h), .. }) = ann.args.first()
                {
                    return Some(h.clone());
                }
                None
            });
            let router_ann = f
                .annotations
                .iter()
                .find(|ann| {
                    ann.target.starts_with("router.")
                        || ann.target.starts_with("schedule.")
                        || ann.target.starts_with("app.")
                })
                .cloned();
            let db_anns: Vec<FieldAnnotation> = f
                .annotations
                .iter()
                .filter(|ann| ann.target.starts_with("db."))
                .cloned()
                .collect();
            resolved_fields.push(ResolvedField {
                name: f.name.clone(),
                json_name,
                ty,
                is_scalar,
                slot_idx,
                env_name,
                cli_ann,
                cli_handler,
                router_ann,
                db_anns,
                default: None,
            });
        }
        let mut db_table = None;
        let mut is_http_query = false;
        let mut http_status: Option<u16> = None;
        let mut grpc_status: Option<i32> = None;
        for it in &program.items {
            let matched_item = match &it.kind {
                ItemKind::Struct { name: sname, .. } if sname == name => true,
                ItemKind::Error { name: ename, .. } if ename == name => true,
                _ => false,
            };
            if !matched_item {
                continue;
            }
            for ann in &it.annotations {
                match ann.target.as_str() {
                    "db.table" => {
                        if let Some(Expr { kind: ExprKind::String(t), .. }) = ann.args.first() {
                            db_table = Some(t.clone());
                        }
                    }
                    "http.query" => {
                        if matches!(it.kind, ItemKind::Error { .. }) {
                            return Err(format!("@http.query cannot be applied to error '{}'", name));
                        }
                        if !ann.args.is_empty() {
                            return Err(format!("@http.query on '{}' takes no arguments", name));
                        }
                        is_http_query = true;
                    }
                    "http.status" => {
                        if ann.args.len() != 1 {
                            return Err(format!(
                                "@http.status on '{}' expects 1 integer status code (100..=599)",
                                name
                            ));
                        }
                        let Some(Expr { kind: ExprKind::Int(code), .. }) = ann.args.first() else {
                            return Err(format!(
                                "@http.status on '{}' expects an integer literal status code",
                                name
                            ));
                        };
                        if !(100..=599).contains(code) {
                            return Err(format!(
                                "@http.status({}) on '{}' must be between 100 and 599",
                                code, name
                            ));
                        }
                        http_status = Some(*code as u16);
                    }
                    "grpc.status" => {
                        if !matches!(it.kind, ItemKind::Error { .. }) {
                            return Err(format!(
                                "@grpc.status can only be applied to error declarations (found on '{}')",
                                name
                            ));
                        }
                        grpc_status = Some(crate::frontend::check_grpc::parse_grpc_status_annotation(
                            name, ann,
                        )?);
                    }
                    _ => {}
                }
            }
            break;
        }
        if is_http_query {
            checked.http_query_structs.insert(name.clone());
        }
        if let Some(code) = http_status {
            checked.http_status_by_struct.insert(name.clone(), code);
        }
        if let Some(code) = grpc_status {
            checked.grpc_status_by_error.insert(name.clone(), code);
        }
        checked.structs[*id] = ResolvedStruct {
            schema_id: *id as u32,
            name: name.clone(),
            db_table,
            fields: resolved_fields,
            scalar_len,
            obj_len,
        };
        let mut schema = StructSchema::with_flags(
            *id as u32,
            name,
            schema_fields,
            checked.error_structs.contains(name),
            enum_tags.get(id).cloned(),
        );
        schema.http_status = http_status;
        checked.struct_schemas[*id] = schema;
    }

    let tmpl_list: Vec<(Vec<String>, TypeBounds, Vec<FieldDef>)> = checked
        .generic_structs
        .values()
        .map(|t| (t.type_params.clone(), t.type_bounds.clone(), t.fields.clone()))
        .collect();
    for (tps, tbs, fields) in tmpl_list {
        validate_type_bounds(&tps, &tbs, checked)?;
        let tp_set: HashSet<String> = tps.into_iter().collect();
        for f in fields {
            resolve_type_expr_with_scope(&f.ty, checked, &tp_set)?;
        }
    }

    desugar_impl_items(program, checked)?;
    desugar_test_hooks_and_fixtures(program, checked)?;

    for item in &program.items {
        if let ItemKind::Func { name, type_params, type_bounds, params, return_type, .. } = &item.kind {
            if checked.native_direct_fns.contains_key(name) {
                return Err(format!("Function '{}' conflicts with imported identifier", name));
            }
            if !type_params.is_empty() {
                check_unique_type_params(type_params)?;
                validate_type_bounds(type_params, type_bounds, checked)?;
                let tp_set: HashSet<String> = type_params.iter().cloned().collect();
                let mut p_tys = Vec::with_capacity(params.len());
                for p in params {
                    p_tys.push(resolve_type_expr_with_scope(&p.ty, checked, &tp_set)?);
                }
                let ret_ty = match return_type {
                    Some(rt) => resolve_type_expr_with_scope(rt, checked, &tp_set)?,
                    None => Type::Void,
                };
                if checked.func_by_name.contains_key(name)
                    || checked
                        .generic_funcs
                        .insert(
                            name.clone(),
                            GenericFuncTemplate {
                                type_params: type_params.clone(),
                                type_bounds: type_bounds.clone(),
                                params: p_tys,
                                return_type: ret_ty,
                                item: item.clone(),
                            },
                        )
                        .is_some()
                {
                    return Err(format!("Duplicate function '{}'", name));
                }
                continue;
            }
            if checked.generic_funcs.contains_key(name) {
                return Err(format!("Duplicate function '{}'", name));
            }
            let fid = checked.funcs.len() as u32;
            if checked.func_by_name.insert(name.clone(), fid).is_some() {
                return Err(format!("Duplicate function '{}'", name));
            }
            let mut p_tys = Vec::with_capacity(params.len());
            for p in params {
                p_tys.push(checked.resolve_type_mut(&p.ty)?);
            }
            let ret_ty = match return_type {
                Some(rt) => checked.resolve_type_mut(rt)?,
                None => Type::Void,
            };
            let defaults = vec![None; p_tys.len()];
            checked.funcs.push(FuncSig {
                name: name.clone(),
                params: p_tys,
                defaults,
                return_type: ret_ty,
            });
        } else if let ItemKind::Job(j) = &item.kind {
            if checked.generic_funcs.contains_key(&j.name) {
                return Err(format!("Duplicate function '{}'", j.name));
            }
            let fid = checked.funcs.len() as u32;
            if checked.func_by_name.insert(j.name.clone(), fid).is_some() {
                return Err(format!("Duplicate function '{}'", j.name));
            }
            let ret_ty = match &j.return_type {
                Some(rt) => checked.resolve_type(rt)?,
                None => Type::Void,
            };
            checked.funcs.push(FuncSig {
                name: j.name.clone(),
                params: Vec::new(),
                defaults: Vec::new(),
                return_type: ret_ty,
            });
        } else if let ItemKind::Query(q) = &item.kind {
            let name = &q.name;
            let params = &q.params;
            let return_type = &q.return_type;
            let model_name = &q.model_name;
            let mode = q.mode;
            if checked.generic_funcs.contains_key(name) {
                return Err(format!("Duplicate function '{}'", name));
            }
            let fid = checked.funcs.len() as u32;
            if checked.func_by_name.insert(name.clone(), fid).is_some() {
                return Err(format!("Duplicate function '{}'", name));
            }
            let mut p_tys = Vec::with_capacity(params.len());
            for p in params {
                p_tys.push(checked.resolve_type_mut(&p.ty)?);
            }
            let (base_ret, full_ret) = query_return_types(model_name, mode);
            let ret_ty = match return_type {
                Some(rt) => {
                    let resolved = checked.resolve_type_mut(rt)?;
                    if resolved == base_ret {
                        full_ret
                    } else {
                        resolved
                    }
                }
                None => full_ret,
            };
            let defaults = vec![None; p_tys.len()];
            checked.funcs.push(FuncSig {
                name: name.clone(),
                params: p_tys,
                defaults,
                return_type: ret_ty,
            });
        }
    }
    crate::frontend::check_grpc::register_service_signatures(program, checked)?;
    Ok(())
}

pub(crate) fn validate_type_bounds(
    type_params: &[String],
    type_bounds: &[(String, Vec<String>)],
    checked: &CheckedProgram,
) -> Result<(), String> {
    let tp_set: HashSet<&str> = type_params.iter().map(String::as_str).collect();
    for (tp, bounds) in type_bounds {
        if !tp_set.contains(tp.as_str()) {
            return Err(format!("Unknown bounded type parameter '{}'", tp));
        }
        for iface in bounds {
            if !checked.interfaces.contains_key(iface) {
                return Err(format!(
                    "Unknown interface '{}' in bound for type parameter '{}'",
                    iface, tp
                ));
            }
        }
    }
    Ok(())
}

fn sanitize_method_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn resolve_impl_target_key(
    type_params: &[String],
    target_type: &TypeExpr,
    checked: &mut CheckedProgram,
) -> Result<String, String> {
    match target_type {
        TypeExpr::Named(n) => {
            if checked.generic_structs.contains_key(n) {
                return Err(format!(
                    "Cannot implement methods for generic type '{}' without type parameters",
                    n
                ));
            }
            if matches!(
                n.as_str(),
                "Int" | "Float" | "Bool" | "String" | "Bytes" | "Void"
            ) || checked.struct_by_name.contains_key(n)
                || checked.enums.contains_key(n)
                || checked.data_enums.contains_key(n)
            {
                Ok(n.clone())
            } else {
                Err(format!("Unknown target type '{}' in impl block", n))
            }
        }
        TypeExpr::Generic { name, type_args: args } => {
            if checked.generic_structs.contains_key(name)
                && type_params.len() == args.len()
                && args
                    .iter()
                    .zip(type_params.iter())
                    .all(|(a, tp)| matches!(a, TypeExpr::Named(s) if s == tp))
            {
                return Ok(name.clone());
            }
            let ty = checked.resolve_type_mut(target_type)?;
            Ok(type_key_for_concrete(checked, &ty).0)
        }
        _ => {
            let ty = checked.resolve_type_mut(target_type)?;
            Ok(type_key_for_concrete(checked, &ty).0)
        }
    }
}

fn desugar_impl_items(
    program: &mut Program,
    checked: &mut CheckedProgram,
) -> Result<(), String> {
    let mut desugared_methods = Vec::new();
    for item in &program.items {
        let ItemKind::Impl {
            type_params,
            type_bounds,
            interface_name,
            target_type,
            methods,
        } = &item.kind
        else {
            continue;
        };

        if !type_params.is_empty() {
            check_unique_type_params(type_params)?;
        }
        validate_type_bounds(type_params, type_bounds, checked)?;
        let type_key = resolve_impl_target_key(type_params, target_type, checked)?;

        let self_subst: HashMap<String, TypeExpr> =
            HashMap::from([("Self".to_string(), target_type.clone())]);
        let impl_tp_set: HashSet<String> = type_params.iter().cloned().collect();

        if let Some(iface_name) = interface_name {
            let Some(iface_methods) = checked.interfaces.get(iface_name).cloned() else {
                return Err(format!(
                    "Unknown interface '{}' in impl for '{}'",
                    iface_name, type_key
                ));
            };
            if checked
                .interface_impls
                .insert(
                    (iface_name.clone(), type_key.clone()),
                    (type_params.clone(), type_bounds.clone()),
                )
                .is_some()
            {
                return Err(format!(
                    "Interface '{}' is already implemented for '{}'",
                    iface_name, type_key
                ));
            }
            let mut impl_method_map: HashMap<&str, &Item> = HashMap::new();
            for m_item in methods {
                if let ItemKind::Func { name, .. } = &m_item.kind
                    && impl_method_map.insert(name.as_str(), m_item).is_some()
                {
                    return Err(format!(
                        "Duplicate method '{}' in impl '{}' for '{}'",
                        name, iface_name, type_key
                    ));
                }
            }
            for im in &iface_methods {
                let Some(m_item) = impl_method_map.remove(im.name.as_str()) else {
                    return Err(format!(
                        "Missing method '{}' required by interface '{}' in impl for '{}'",
                        im.name, iface_name, type_key
                    ));
                };
                let ItemKind::Func {
                    params: impl_params,
                    return_type: impl_ret,
                    type_params: m_tparams,
                    ..
                } = &m_item.kind
                else {
                    continue;
                };
                if !m_tparams.is_empty() {
                    return Err(format!(
                        "Interface implementation method '{}.{}' cannot declare extra type parameters",
                        type_key, im.name
                    ));
                }
                let impl_has_self =
                    matches!(impl_params.first(), Some(p) if p.name == "self");
                if impl_has_self != im.has_self {
                    return Err(format!(
                        "Method '{}.{}' self receiver mismatch with interface '{}'",
                        type_key, im.name, iface_name
                    ));
                }
                if impl_params.len() != im.params.len() {
                    return Err(format!(
                        "Method '{}.{}' parameter count mismatch with interface '{}': expected {}, got {}",
                        type_key,
                        im.name,
                        iface_name,
                        im.params.len(),
                        impl_params.len()
                    ));
                }
                for (expected_te, got_p) in im.params.iter().zip(impl_params.iter()) {
                    let mut exp = expected_te.clone();
                    subst_type_expr(&mut exp, &self_subst);
                    let mut got = got_p.ty.clone();
                    subst_type_expr(&mut got, &self_subst);
                    let exp_ty = resolve_type_expr_with_scope(&exp, checked, &impl_tp_set)?;
                    let got_ty = resolve_type_expr_with_scope(&got, checked, &impl_tp_set)?;
                    if exp_ty != got_ty {
                        return Err(format!(
                            "Method '{}.{}' parameter '{}' type mismatch for interface '{}': expected {}, got {}",
                            type_key, im.name, got_p.name, iface_name, exp_ty, got_ty
                        ));
                    }
                }
                let exp_rt_ty = match &im.return_type {
                    Some(rt) => {
                        let mut te = rt.clone();
                        subst_type_expr(&mut te, &self_subst);
                        resolve_type_expr_with_scope(&te, checked, &impl_tp_set)?
                    }
                    None => Type::Void,
                };
                let got_rt_ty = match impl_ret {
                    Some(rt) => {
                        let mut te = rt.clone();
                        subst_type_expr(&mut te, &self_subst);
                        resolve_type_expr_with_scope(&te, checked, &impl_tp_set)?
                    }
                    None => Type::Void,
                };
                if exp_rt_ty != got_rt_ty {
                    return Err(format!(
                        "Method '{}.{}' return type mismatch for interface '{}': expected {}, got {}",
                        type_key, im.name, iface_name, exp_rt_ty, got_rt_ty
                    ));
                }
            }
            if let Some((extra_name, _)) = impl_method_map.into_iter().next() {
                return Err(format!(
                    "Method '{}' is not part of interface '{}'",
                    extra_name, iface_name
                ));
            }
        }

        let sanitized = sanitize_method_key(&type_key);
        for m_item in methods {
            let ItemKind::Func {
                name: mname,
                type_params: m_tparams,
                type_bounds: m_tbounds,
                params: m_params,
                return_type: m_ret,
                body: m_body,
                ..
            } = &m_item.kind
            else {
                continue;
            };
            let mut combined_tp = type_params.clone();
            combined_tp.extend(m_tparams.iter().cloned());
            if !combined_tp.is_empty() {
                check_unique_type_params(&combined_tp)?;
            }
            let mut combined_tb = type_bounds.clone();
            combined_tb.extend(m_tbounds.iter().cloned());
            validate_type_bounds(&combined_tp, &combined_tb, checked)?;

            let has_self = matches!(m_params.first(), Some(p) if p.name == "self");
            let mut new_params = m_params.clone();
            for p in &mut new_params {
                subst_type_expr(&mut p.ty, &self_subst);
            }
            let mut new_ret = m_ret.clone();
            if let Some(rt) = &mut new_ret {
                subst_type_expr(rt, &self_subst);
            }
            let mut new_body = m_body.clone();
            subst_block(&mut new_body, &self_subst);

            let fn_name = format!("__method_{}__{}", sanitized, mname);
            if checked
                .type_methods
                .insert(
                    (type_key.clone(), mname.clone()),
                    MethodMeta {
                        fn_name: fn_name.clone(),
                        has_self,
                        impl_type_params: type_params.clone(),
                        span: m_item.span,
                    },
                )
                .is_some()
            {
                return Err(format!("Duplicate method '{}.{}'", type_key, mname));
            }

            desugared_methods.push(Item {
                kind: ItemKind::Func {
                    name: fn_name,
                    type_params: combined_tp,
                    type_bounds: combined_tb,
                    params: new_params,
                    return_type: new_ret,
                    body: new_body,
                    is_validator: false,
                },
                span: m_item.span,
                is_exported: false,
                is_imported: m_item.is_imported,
                doc: m_item.doc.clone(),
                annotations: Vec::new(),
                source_file: m_item.source_file.clone(),
            });
        }
    }
    program.items.extend(desugared_methods);
    Ok(())
}

fn desugar_test_hooks_and_fixtures(
    program: &mut Program,
    checked: &mut CheckedProgram,
) -> Result<(), String> {
    let mut desugared = Vec::new();
    let mut before_idx = 0usize;
    let mut after_idx = 0usize;
    for item in &program.items {
        match &item.kind {
            ItemKind::BeforeEach { body } => {
                let fn_name = format!("__cdt_before_each_{}", before_idx);
                before_idx += 1;
                checked.test_before_each_fns.push(fn_name.clone());
                desugared.push(Item {
                    kind: ItemKind::Func {
                        name: fn_name,
                        type_params: Vec::new(),
                        type_bounds: Vec::new(),
                        params: Vec::new(),
                        return_type: None,
                        body: body.clone(),
                        is_validator: false,
                    },
                    span: item.span,
                    is_exported: false,
                    is_imported: false,
                    doc: None,
                    annotations: Vec::new(),
                    source_file: item.source_file.clone(),
                });
            }
            ItemKind::AfterEach { body } => {
                let fn_name = format!("__cdt_after_each_{}", after_idx);
                after_idx += 1;
                checked.test_after_each_fns.push(fn_name.clone());
                desugared.push(Item {
                    kind: ItemKind::Func {
                        name: fn_name,
                        type_params: Vec::new(),
                        type_bounds: Vec::new(),
                        params: Vec::new(),
                        return_type: None,
                        body: body.clone(),
                        is_validator: false,
                    },
                    span: item.span,
                    is_exported: false,
                    is_imported: false,
                    doc: None,
                    annotations: Vec::new(),
                    source_file: item.source_file.clone(),
                });
            }
            ItemKind::Fixture {
                name,
                return_type,
                body,
            } => {
                let fn_name = format!("__cdt_fixture_{}", name);
                let ret_ty = checked.resolve_type_mut(return_type)?;
                if checked
                    .fixtures
                    .insert(name.clone(), (fn_name.clone(), ret_ty))
                    .is_some()
                {
                    return Err(format!("Duplicate fixture '{}'", name));
                }
                desugared.push(Item {
                    kind: ItemKind::Func {
                        name: fn_name,
                        type_params: Vec::new(),
                        type_bounds: Vec::new(),
                        params: Vec::new(),
                        return_type: Some(return_type.clone()),
                        body: body.clone(),
                        is_validator: false,
                    },
                    span: item.span,
                    is_exported: false,
                    is_imported: false,
                    doc: None,
                    annotations: Vec::new(),
                    source_file: item.source_file.clone(),
                });
            }
            _ => {}
        }
    }
    program.items.extend(desugared);
    Ok(())
}

pub(crate) fn query_return_types(model_name: &str, mode: QueryModeAst) -> (Type, Type) {
    use crate::frontend::types::TypeId;
    let model_ty = Type::Custom(TypeId::program(model_name));
    let base = match mode {
        QueryModeAst::All => Type::List(Box::new(model_ty)),
        QueryModeAst::First => Type::Optional(Box::new(model_ty)),
        QueryModeAst::Count | QueryModeAst::Delete => Type::Int,
        QueryModeAst::Exists => Type::Bool,
    };
    let db_err = Type::Custom(TypeId::native("cdt.db", "DbError"));
    let full = Type::union(vec![base.clone(), db_err]);
    (base, full)
}
