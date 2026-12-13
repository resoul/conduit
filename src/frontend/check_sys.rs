use crate::frontend::ast::{Expr, ExprKind, NamedArg, TypeExpr};
use crate::frontend::check::{CheckedProgram, Checker, HttpRouterDeclEntry, HttpRouterDeclKind};
use crate::frontend::check_native::check_fields_ctor;
use crate::frontend::types::{ModuleId, Type, TypeId};

impl Checker<'_> {
    pub(crate) fn check_path_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        if !type_args.is_empty() || !named_args.is_empty() {
            return Err(format!("path.{} does not accept type or named arguments", sym));
        }
        match sym {
            "join" | "with_ext" => {
                if args.len() != 2 {
                    return Err(format!("path.{} expects 2 String arguments", sym));
                }
                let (a0, a1) = args.split_at_mut(1);
                self.check_expr(&mut a0[0], Some(&Type::String))?;
                if a0[0].ty != Type::String {
                    return Err(format!("path.{} expects String, got {}", sym, a0[0].ty));
                }
                self.check_expr(&mut a1[0], Some(&Type::String))?;
                if a1[0].ty != Type::String {
                    return Err(format!("path.{} expects String, got {}", sym, a1[0].ty));
                }
                Ok(Type::String)
            }
            "safe_join" => {
                if args.len() != 2 {
                    return Err("path.safe_join(root, rel) expects 2 String arguments".to_string());
                }
                let (a0, a1) = args.split_at_mut(1);
                self.check_expr(&mut a0[0], Some(&Type::String))?;
                if a0[0].ty != Type::String {
                    return Err(format!("path.safe_join expects String root, got {}", a0[0].ty));
                }
                self.check_expr(&mut a1[0], Some(&Type::String))?;
                if a1[0].ty != Type::String {
                    return Err(format!("path.safe_join expects String rel, got {}", a1[0].ty));
                }
                Ok(Type::Optional(Box::new(Type::String)))
            }
            "join_all" => {
                if args.len() != 1 {
                    return Err("path.join_all(parts) expects 1 [String] argument".to_string());
                }
                let expected = Type::List(Box::new(Type::String));
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!("path.join_all expects [String], got {}", args[0].ty));
                }
                Ok(Type::String)
            }
            "dirname" | "basename" | "ext" | "stem" | "normalize" | "is_abs" => {
                if args.len() != 1 {
                    return Err(format!("path.{}(p) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("path.{} expects String, got {}", sym, args[0].ty));
                }
                if sym == "is_abs" {
                    Ok(Type::Bool)
                } else {
                    Ok(Type::String)
                }
            }
            other => Err(format!("Unknown cdt.path symbol '{}'", other)),
        }
    }

    pub(crate) fn check_process_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let proc_err = Type::Custom(TypeId::native("cdt.process", "ProcessError"));
        let proc_out = Type::Custom(TypeId::native("cdt.process", "Output"));
        match sym {
            "ProcessError" => {
                if !type_args.is_empty() {
                    return Err("ProcessError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "ProcessError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    proc_err,
                )
            }
            "Output" => {
                if !type_args.is_empty() {
                    return Err("Output does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "Output",
                    &[
                        ("code", Type::Int),
                        ("stdout", Type::String),
                        ("stderr", Type::String),
                    ],
                    args,
                    named_args,
                    proc_out,
                )
            }
            "run" | "status" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err(format!("process.{}(cmd, args) expects 2 arguments", sym));
                }
                let (a0, a1) = args.split_at_mut(1);
                self.check_expr(&mut a0[0], Some(&Type::String))?;
                if a0[0].ty != Type::String {
                    return Err(format!("process.{} expects String cmd, got {}", sym, a0[0].ty));
                }
                let expected_args = Type::List(Box::new(Type::String));
                self.check_expr(&mut a1[0], Some(&expected_args))?;
                if a1[0].ty != expected_args {
                    return Err(format!("process.{} expects [String] args, got {}", sym, a1[0].ty));
                }
                if sym == "run" {
                    Ok(Type::union(vec![proc_out, proc_err]))
                } else {
                    Ok(Type::union(vec![Type::Int, proc_err]))
                }
            }
            "pipe" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("process.pipe(commands) expects 1 [[String]] argument".to_string());
                }
                let expected = Type::List(Box::new(Type::List(Box::new(Type::String))));
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!("process.pipe expects [[String]], got {}", args[0].ty));
                }
                Ok(Type::union(vec![proc_out, proc_err]))
            }
            "cwd" | "pid" => {
                if !type_args.is_empty() || !named_args.is_empty() || !args.is_empty() {
                    return Err(format!("process.{}() takes 0 arguments", sym));
                }
                if sym == "cwd" {
                    Ok(Type::union(vec![Type::String, proc_err]))
                } else {
                    Ok(Type::Int)
                }
            }
            "set_cwd" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("process.set_cwd(dir) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("process.set_cwd expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![Type::Void, proc_err]))
            }
            "exit" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("process.exit(code) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("process.exit expects Int, got {}", args[0].ty));
                }
                Ok(Type::Void)
            }
            other => Err(format!("Unknown cdt.process symbol '{}'", other)),
        }
    }

    pub(crate) fn check_crypto_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let crypto_err = Type::Custom(TypeId::native("cdt.crypto", "CryptoError"));
        match sym {
            "CryptoError" => {
                if !type_args.is_empty() {
                    return Err("CryptoError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "CryptoError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    crypto_err,
                )
            }
            "sha256" | "base64_encode" | "base64_decode" | "hex_encode" | "hex_decode"
            | "hash_password" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(format!("crypto.{}(data) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("crypto.{} expects String, got {}", sym, args[0].ty));
                }
                if matches!(sym, "base64_decode" | "hex_decode" | "hash_password") {
                    Ok(Type::union(vec![Type::String, crypto_err]))
                } else {
                    Ok(Type::String)
                }
            }
            "password_needs_rehash" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(
                        "crypto.password_needs_rehash(encoded) expects 1 String argument"
                            .to_string(),
                    );
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!(
                        "crypto.password_needs_rehash expects String, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Bool)
            }
            "verify_password" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err(
                        "crypto.verify_password(password, encoded) expects 2 String arguments"
                            .to_string(),
                    );
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::String))?;
                    if arg.ty != Type::String {
                        return Err(format!(
                            "crypto.verify_password argument {} expects String, got {}",
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::union(vec![Type::Bool, crypto_err]))
            }
            "constant_time_eq" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("crypto.constant_time_eq(a, b) expects 2 String arguments".to_string());
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::String))?;
                    if arg.ty != Type::String {
                        return Err(format!(
                            "crypto.constant_time_eq argument {} expects String, got {}",
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::Bool)
            }
            "hmac_sha256" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("crypto.hmac_sha256(key, data) expects 2 String arguments".to_string());
                }
                let (a0, a1) = args.split_at_mut(1);
                self.check_expr(&mut a0[0], Some(&Type::String))?;
                if a0[0].ty != Type::String {
                    return Err(format!("crypto.hmac_sha256 expects String key, got {}", a0[0].ty));
                }
                self.check_expr(&mut a1[0], Some(&Type::String))?;
                if a1[0].ty != Type::String {
                    return Err(format!("crypto.hmac_sha256 expects String data, got {}", a1[0].ty));
                }
                Ok(Type::String)
            }
            "uuid_v4" => {
                if !type_args.is_empty() || !named_args.is_empty() || !args.is_empty() {
                    return Err("crypto.uuid_v4() takes 0 arguments".to_string());
                }
                Ok(Type::String)
            }
            "random_bytes_hex" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("crypto.random_bytes_hex(len) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!(
                        "crypto.random_bytes_hex expects Int, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::union(vec![Type::String, crypto_err]))
            }
            "random_int" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("crypto.random_int(min, max) expects 2 Int arguments".to_string());
                }
                let (a0, a1) = args.split_at_mut(1);
                self.check_expr(&mut a0[0], Some(&Type::Int))?;
                if a0[0].ty != Type::Int {
                    return Err(format!("crypto.random_int expects Int min, got {}", a0[0].ty));
                }
                self.check_expr(&mut a1[0], Some(&Type::Int))?;
                if a1[0].ty != Type::Int {
                    return Err(format!("crypto.random_int expects Int max, got {}", a1[0].ty));
                }
                Ok(Type::union(vec![Type::Int, crypto_err]))
            }
            other => Err(format!("Unknown cdt.crypto symbol '{}'", other)),
        }
    }

    pub(crate) fn check_url_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let url_err = Type::Custom(TypeId::native("cdt.url", "UrlError"));
        let url_ty = Type::Custom(TypeId::native("cdt.url", "Url"));
        match sym {
            "UrlError" => {
                if !type_args.is_empty() {
                    return Err("UrlError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "UrlError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    url_err,
                )
            }
            "Url" => {
                if !type_args.is_empty() {
                    return Err("Url does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "Url",
                    &[
                        ("scheme", Type::String),
                        ("host", Type::String),
                        ("port", Type::Int),
                        ("path", Type::String),
                        ("query", Type::String),
                        ("fragment", Type::String),
                    ],
                    args,
                    named_args,
                    url_ty,
                )
            }
            "parse" | "encode" | "decode" | "decode_query" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(format!("url.{}(s) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("url.{} expects String, got {}", sym, args[0].ty));
                }
                match sym {
                    "parse" => Ok(Type::union(vec![url_ty, url_err])),
                    "encode" => Ok(Type::String),
                    "decode" => Ok(Type::union(vec![Type::String, url_err])),
                    "decode_query" => Ok(Type::union(vec![
                        Type::Map(Box::new(Type::String), Box::new(Type::String)),
                        url_err,
                    ])),
                    _ => unreachable!(),
                }
            }
            "encode_query" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(
                        "url.encode_query(params) expects 1 Map<String, String> argument"
                            .to_string(),
                    );
                }
                let expected = Type::Map(Box::new(Type::String), Box::new(Type::String));
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!(
                        "url.encode_query expects Map<String, String>, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::String)
            }
            other => Err(format!("Unknown cdt.url symbol '{}'", other)),
        }
    }

    pub(crate) fn check_csv_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let csv_err = Type::Custom(TypeId::native("cdt.csv", "CsvError"));
        let rows_ty = Type::List(Box::new(Type::List(Box::new(Type::String))));
        let records_ty = Type::List(Box::new(Type::Map(
            Box::new(Type::String),
            Box::new(Type::String),
        )));
        match sym {
            "CsvError" => {
                if !type_args.is_empty() {
                    return Err("CsvError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "CsvError",
                    &[
                        ("kind", Type::String),
                        ("line", Type::Int),
                        ("message", Type::String),
                    ],
                    args,
                    named_args,
                    csv_err,
                )
            }
            "parse" | "parse_records" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(format!("csv.{}(text) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("csv.{} expects String, got {}", sym, args[0].ty));
                }
                if sym == "parse" {
                    Ok(Type::union(vec![rows_ty, csv_err]))
                } else {
                    Ok(Type::union(vec![records_ty, csv_err]))
                }
            }
            "parse_with" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("csv.parse_with(text, delimiter) expects 2 String arguments".to_string());
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::String))?;
                    if arg.ty != Type::String {
                        return Err(format!(
                            "csv.parse_with argument {} expects String, got {}",
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::union(vec![rows_ty, csv_err]))
            }
            "stringify" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("csv.stringify(rows) expects 1 [[String]] argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&rows_ty))?;
                if args[0].ty != rows_ty {
                    return Err(format!("csv.stringify expects [[String]], got {}", args[0].ty));
                }
                Ok(Type::String)
            }
            "stringify_with" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err(
                        "csv.stringify_with(rows, delimiter) expects [[String]] and String"
                            .to_string(),
                    );
                }
                self.check_expr(&mut args[0], Some(&rows_ty))?;
                if args[0].ty != rows_ty {
                    return Err(format!(
                        "csv.stringify_with expects [[String]], got {}",
                        args[0].ty
                    ));
                }
                self.check_expr(&mut args[1], Some(&Type::String))?;
                if args[1].ty != Type::String {
                    return Err(format!(
                        "csv.stringify_with delimiter expects String, got {}",
                        args[1].ty
                    ));
                }
                Ok(Type::union(vec![Type::String, csv_err]))
            }
            other => Err(format!("Unknown cdt.csv symbol '{}'", other)),
        }
    }

    pub(crate) fn check_math_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &[NamedArg],
    ) -> Result<Type, String> {
        if !type_args.is_empty() || !named_args.is_empty() {
            return Err(format!("math.{} does not accept type or named arguments", sym));
        }
        match sym {
            "pi" | "e" | "tau" => {
                if !args.is_empty() {
                    return Err(format!("math.{}() expects 0 arguments", sym));
                }
                Ok(Type::Float)
            }
            "sqrt" | "sin" | "cos" | "tan" | "asin" | "acos" | "atan" | "exp" | "ln"
            | "log10" | "floor" | "ceil" | "round" | "trunc" => {
                if args.len() != 1 {
                    return Err(format!("math.{}(x) expects 1 Float argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::Float))?;
                if args[0].ty != Type::Float {
                    return Err(format!("math.{} expects Float, got {}", sym, args[0].ty));
                }
                Ok(Type::Float)
            }
            "pow" | "atan2" | "hypot" => {
                if args.len() != 2 {
                    return Err(format!("math.{}(a, b) expects 2 Float arguments", sym));
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::Float))?;
                    if arg.ty != Type::Float {
                        return Err(format!(
                            "math.{} argument {} expects Float, got {}",
                            sym,
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::Float)
            }
            other => Err(format!("Unknown cdt.math symbol '{}'", other)),
        }
    }

    pub(crate) fn check_log_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &[NamedArg],
    ) -> Result<Type, String> {
        if !type_args.is_empty() || !named_args.is_empty() {
            return Err(format!("log.{} does not accept type or named arguments", sym));
        }
        match sym {
            "debug" | "info" | "warn" | "error" | "set_level" => {
                if args.len() != 1 {
                    return Err(format!("log.{}(msg) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("log.{} expects String, got {}", sym, args[0].ty));
                }
                Ok(Type::Void)
            }
            "set_json" => {
                if args.len() != 1 {
                    return Err("log.set_json(enabled) expects 1 Bool argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Bool))?;
                if args[0].ty != Type::Bool {
                    return Err(format!("log.set_json expects Bool, got {}", args[0].ty));
                }
                Ok(Type::Void)
            }
            "get_level" => {
                if !args.is_empty() {
                    return Err("log.get_level() expects 0 arguments".to_string());
                }
                Ok(Type::String)
            }
            other => Err(format!("Unknown cdt.log symbol '{}'", other)),
        }
    }

    pub(crate) fn check_http_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let http_err = Type::Custom(TypeId::native("cdt.http", "HttpError"));
        let req_ty = Type::Custom(TypeId::native("cdt.http", "Request"));
        let resp_ty = Type::Custom(TypeId::native("cdt.http", "Response"));
        let bin_resp_ty = Type::Custom(TypeId::native("cdt.http", "BinaryResponse"));
        let router_ty = Type::Custom(TypeId::native("cdt.http", "Router"));
        let cookie_ty = Type::Custom(TypeId::native("cdt.http", "Cookie"));
        let str_map = Type::Map(Box::new(Type::String), Box::new(Type::String));
        let int_list = Type::List(Box::new(Type::Int));

        match sym {
            "HttpError" => {
                if !type_args.is_empty() {
                    return Err("HttpError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "HttpError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    http_err,
                )
            }
            "Request" => {
                if !type_args.is_empty() {
                    return Err("Request does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "Request",
                    &[
                        ("method", Type::String),
                        ("path", Type::String),
                        ("body", Type::union(vec![Type::String, Type::Bytes])),
                        ("headers", str_map.clone()),
                        ("query", str_map.clone()),
                        ("params", str_map),
                    ],
                    args,
                    named_args,
                    req_ty,
                )
            }
            "Response" => {
                if !type_args.is_empty() {
                    return Err("Response does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "Response",
                    &[
                        ("status", Type::Int),
                        ("body", Type::String),
                        ("headers", str_map),
                    ],
                    args,
                    named_args,
                    resp_ty,
                )
            }
            "BinaryResponse" => {
                if !type_args.is_empty() {
                    return Err("BinaryResponse does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "BinaryResponse",
                    &[
                        ("status", Type::Int),
                        ("body", Type::union(vec![Type::Bytes, int_list])),
                        ("headers", str_map),
                    ],
                    args,
                    named_args,
                    bin_resp_ty,
                )
            }
            "text" | "html" | "json" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(format!("http.{}(body) expects 1 String argument", sym));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.{} expects String, got {}", sym, args[0].ty));
                }
                Ok(resp_ty)
            }
            "response" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("http.response(status, body) expects Int and String".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("http.response status expects Int, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], Some(&Type::String))?;
                if args[1].ty != Type::String {
                    return Err(format!("http.response body expects String, got {}", args[1].ty));
                }
                Ok(resp_ty)
            }
            "response_with" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 3 {
                    return Err(
                        "http.response_with(status, body, headers) expects (Int, String, Map<String, String>)"
                            .to_string(),
                    );
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("http.response_with status expects Int, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], Some(&Type::String))?;
                if args[1].ty != Type::String {
                    return Err(format!("http.response_with body expects String, got {}", args[1].ty));
                }
                self.check_expr(&mut args[2], Some(&str_map))?;
                if args[2].ty != str_map {
                    return Err(format!(
                        "http.response_with headers expects Map<String, String>, got {}",
                        args[2].ty
                    ));
                }
                Ok(resp_ty)
            }
            "router" => {
                if !type_args.is_empty() || !named_args.is_empty() || !args.is_empty() {
                    return Err("http.router() takes 0 arguments".to_string());
                }
                Ok(router_ty)
            }
            "client" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() > 1 {
                    return Err("http.client(base_url?) expects 0 or 1 String argument".to_string());
                }
                if args.len() == 1 {
                    self.check_expr(&mut args[0], Some(&Type::String))?;
                    if args[0].ty != Type::String {
                        return Err(format!("http.client base_url expects String, got {}", args[0].ty));
                    }
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Client")))
            }
            "build" | "serve" => {
                let expect_args = usize::from(sym == "serve");
                if type_args.len() != 1 || !named_args.is_empty() || args.len() != expect_args {
                    return Err(format!(
                        "http.{}<T>({}) expects 1 type argument and {} value argument(s)",
                        sym,
                        if expect_args == 1 { "addr" } else { "" },
                        expect_args
                    ));
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("http.{}<T>() requires a router type, got {}", sym, target_ty));
                };
                if tid.module != ModuleId::Program {
                    return Err(format!("http.{}<T>() requires a program router type, got {}", sym, target_ty));
                }
                if expect_args == 1 {
                    self.check_expr(&mut args[0], Some(&Type::String))?;
                    if args[0].ty != Type::String {
                        return Err(format!("http.serve<T> addr expects String, got {}", args[0].ty));
                    }
                }
                ensure_http_router_plan(self.checked, &tid.name, &req_ty, &resp_ty)?;
                if sym == "build" {
                    Ok(router_ty)
                } else {
                    Ok(Type::union(vec![Type::Void, http_err]))
                }
            }
            "get" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("http.get(url) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.get url expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            "post" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 2 {
                    return Err("http.post(url, body) expects 2 String arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.post url expects String, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], Some(&Type::String))?;
                if args[1].ty != Type::String {
                    return Err(format!("http.post body expects String, got {}", args[1].ty));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            "request" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 4 {
                    return Err(
                        "http.request(method, url, body, headers) expects (String, String, String, Map<String, String>)"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "method"), (1, "url"), (2, "body")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!(
                            "http.request {} expects String, got {}",
                            label, args[i].ty
                        ));
                    }
                }
                self.check_expr(&mut args[3], Some(&str_map))?;
                if args[3].ty != str_map {
                    return Err(format!(
                        "http.request headers expects Map<String, String>, got {}",
                        args[3].ty
                    ));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            "request_timeout" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 5 {
                    return Err(
                        "http.request_timeout(method, url, body, headers, timeout_ms) expects (String, String, String, Map<String, String>, Int)"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "method"), (1, "url"), (2, "body")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!(
                            "http.request_timeout {} expects String, got {}",
                            label, args[i].ty
                        ));
                    }
                }
                self.check_expr(&mut args[3], Some(&str_map))?;
                if args[3].ty != str_map {
                    return Err(format!(
                        "http.request_timeout headers expects Map<String, String>, got {}",
                        args[3].ty
                    ));
                }
                self.check_expr(&mut args[4], Some(&Type::Int))?;
                if args[4].ty != Type::Int {
                    return Err(format!(
                        "http.request_timeout timeout_ms expects Int, got {}",
                        args[4].ty
                    ));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            "get_bytes" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("http.get_bytes(url) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.get_bytes url expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![bin_resp_ty, http_err]))
            }
            "request_bytes" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 4 {
                    return Err(
                        "http.request_bytes(method, url, body, headers) expects (String, String, Bytes | [Int], Map<String, String>)"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "method"), (1, "url")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!(
                            "http.request_bytes {} expects String, got {}",
                            label, args[i].ty
                        ));
                    }
                }
                self.check_expr(&mut args[2], Some(&int_list))?;
                if args[2].ty != int_list && args[2].ty != Type::Bytes {
                    return Err(format!(
                        "http.request_bytes body expects Bytes or [Int], got {}",
                        args[2].ty
                    ));
                }
                self.check_expr(&mut args[3], Some(&str_map))?;
                if args[3].ty != str_map {
                    return Err(format!(
                        "http.request_bytes headers expects Map<String, String>, got {}",
                        args[3].ty
                    ));
                }
                Ok(Type::union(vec![bin_resp_ty, http_err]))
            }
            "ok_json" => {
                if !type_args.is_empty() || args.len() != 1 || !named_args.is_empty() {
                    return Err("http.ok_json(val) expects 1 argument".to_string());
                }
                self.check_expr(&mut args[0], None)?;
                Ok(resp_ty)
            }
            "status_json" => {
                if !type_args.is_empty() || args.len() != 2 || !named_args.is_empty() {
                    return Err("http.status_json(status, val) expects 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("http.status_json status expects Int, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], None)?;
                Ok(resp_ty)
            }
            "redirect" => {
                if !type_args.is_empty() || !(1..=2).contains(&args.len()) || !named_args.is_empty() {
                    return Err("http.redirect(url, status?) expects 1 or 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.redirect url expects String, got {}", args[0].ty));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&Type::Int))?;
                    if args[1].ty != Type::Int {
                        return Err(format!("http.redirect status expects Int, got {}", args[1].ty));
                    }
                }
                Ok(resp_ty)
            }
            "no_content" => {
                if !type_args.is_empty() || !args.is_empty() || !named_args.is_empty() {
                    return Err("http.no_content() takes 0 arguments".to_string());
                }
                Ok(resp_ty)
            }
            "cookie" => {
                if !type_args.is_empty() || args.len() != 2 || !named_args.is_empty() {
                    return Err("http.cookie(name, value) expects 2 String arguments".to_string());
                }
                for (i, label) in [(0, "name"), (1, "value")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!("http.cookie {} expects String, got {}", label, args[i].ty));
                    }
                }
                Ok(cookie_ty)
            }
            "SseEvent" => {
                if !type_args.is_empty() {
                    return Err("SseEvent does not accept type arguments".to_string());
                }
                let sse_event_ty = Type::Custom(TypeId::native("cdt.http", "SseEvent"));
                let opt_str = Type::Optional(Box::new(Type::String));
                let opt_int = Type::Optional(Box::new(Type::Int));
                if !named_args.is_empty() {
                    if !args.is_empty() {
                        return Err("Cannot mix positional and named arguments in SseEvent".to_string());
                    }
                    let mut seen = std::collections::HashSet::new();
                    let mut has_data = false;
                    for na in named_args.iter_mut() {
                        if !seen.insert(na.name.clone()) {
                            return Err(format!("Duplicate field '{}' in 'SseEvent'", na.name));
                        }
                        let fty = match na.name.as_str() {
                            "event" | "id" => &opt_str,
                            "data" => {
                                has_data = true;
                                &Type::String
                            }
                            "retry" => &opt_int,
                            other => return Err(format!("Type 'SseEvent' has no field '{}'", other)),
                        };
                        self.check_expr(&mut na.value, Some(fty))?;
                        if !na.value.ty.is_assignable_to(fty) {
                            return Err(format!(
                                "Field '{}' expected {}, got {}",
                                na.name, fty, na.value.ty
                            ));
                        }
                    }
                    if !has_data {
                        return Err("SseEvent requires field 'data: String'".to_string());
                    }
                } else if args.len() == 1 {
                    self.check_expr(&mut args[0], Some(&Type::String))?;
                    if args[0].ty != Type::String {
                        return Err(format!("SseEvent(data) expects String, got {}", args[0].ty));
                    }
                } else if args.len() == 4 {
                    let expected = [&opt_str, &opt_str, &Type::String, &opt_int];
                    let names = ["event", "id", "data", "retry"];
                    for ((arg, fty), fname) in args.iter_mut().zip(expected).zip(names) {
                        self.check_expr(arg, Some(fty))?;
                        if !arg.ty.is_assignable_to(fty) {
                            return Err(format!(
                                "Field '{}' expected {}, got {}",
                                fname, fty, arg.ty
                            ));
                        }
                    }
                } else {
                    return Err(
                        "SseEvent expects (data), (event, id, data, retry), or named arguments"
                            .to_string(),
                    );
                }
                Ok(sse_event_ty)
            }
            "sse" => {
                if !type_args.is_empty() || !named_args.is_empty() || !(1..=2).contains(&args.len()) {
                    return Err(
                        "http.sse(ch: Chan<SseEvent>, keep_alive_ms?: Int) expects 1 or 2 arguments"
                            .to_string(),
                    );
                }
                let sse_event_ty = Type::Custom(TypeId::native("cdt.http", "SseEvent"));
                let expected_chan = Type::Generic {
                    type_id: TypeId::native("cdt.chan", "Chan"),
                    type_args: vec![sse_event_ty.clone()],
                };
                self.check_expr(&mut args[0], Some(&expected_chan))?;
                let is_valid = matches!(
                    &args[0].ty,
                    Type::Generic { type_id, type_args: tas }
                    if *type_id == TypeId::native("cdt.chan", "Chan")
                        && tas.as_slice() == [sse_event_ty]
                );
                if !is_valid {
                    return Err(format!(
                        "http.sse expects Chan<http.SseEvent>, got {}",
                        args[0].ty
                    ));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&Type::Int))?;
                    if args[1].ty != Type::Int {
                        return Err(format!(
                            "http.sse keep_alive_ms expects Int, got {}",
                            args[1].ty
                        ));
                    }
                }
                Ok(resp_ty)
            }
            "stream" => {
                if !type_args.is_empty() || !named_args.is_empty() || !(1..=2).contains(&args.len()) {
                    return Err(
                        "http.stream(ch: Chan<Bytes | String>, content_type?: String) expects 1 or 2 arguments"
                            .to_string(),
                    );
                }
                self.check_expr(&mut args[0], None)?;
                let is_valid = match &args[0].ty {
                    Type::Generic { type_id, type_args: tas }
                        if *type_id == TypeId::native("cdt.chan", "Chan") && tas.len() == 1 =>
                    {
                        match &tas[0] {
                            Type::Bytes | Type::String => true,
                            Type::Union(variants) => variants
                                .iter()
                                .all(|v| matches!(v, Type::Bytes | Type::String)),
                            _ => false,
                        }
                    }
                    _ => false,
                };
                if !is_valid {
                    return Err(format!(
                        "http.stream expects Chan<Bytes>, Chan<String>, or Chan<Bytes | String>, got {}",
                        args[0].ty
                    ));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&Type::String))?;
                    if args[1].ty != Type::String {
                        return Err(format!(
                            "http.stream content_type expects String, got {}",
                            args[1].ty
                        ));
                    }
                }
                Ok(resp_ty)
            }
            "get_json" => {
                if type_args.len() != 1 || !(1..=2).contains(&args.len()) || !named_args.is_empty() {
                    return Err("http.get_json<T>(url, query?) expects 1 type argument and 1 or 2 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.get_json url expects String, got {}", args[0].ty));
                }
                if args.len() == 2 {
                    let q_ty = Type::Map(Box::new(Type::String), Box::new(Type::String));
                    self.check_expr(&mut args[1], Some(&q_ty))?;
                    if args[1].ty != q_ty {
                        return Err(format!("http.get_json query expects Map<String, String>, got {}", args[1].ty));
                    }
                }
                Ok(Type::union(vec![target_ty, http_err]))
            }
            "post_json" => {
                if !type_args.is_empty() || args.len() != 2 || !named_args.is_empty() {
                    return Err("http.post_json(url, body) expects 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("http.post_json url expects String, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], None)?;
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            other => Err(format!("Unknown cdt.http symbol '{}'", other)),
        }
    }

    pub(crate) fn check_http_method(
        &mut self,
        type_name: &str,
        method: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
    ) -> Result<Type, String> {
        let http_err = Type::Custom(TypeId::native("cdt.http", "HttpError"));
        let req_ty = Type::Custom(TypeId::native("cdt.http", "Request"));
        let resp_ty = Type::Custom(TypeId::native("cdt.http", "Response"));
        let client_ty = Type::Custom(TypeId::native("cdt.http", "Client"));
        let cookie_ty = Type::Custom(TypeId::native("cdt.http", "Cookie"));
        let multipart_ty = Type::Custom(TypeId::native("cdt.http", "MultipartForm"));
        let str_map = Type::Map(Box::new(Type::String), Box::new(Type::String));
        let str_list_map = Type::Map(
            Box::new(Type::String),
            Box::new(Type::List(Box::new(Type::String))),
        );
        if !(type_name == "Client" && method == "get_json") && !type_args.is_empty() {
            return Err(format!("Method '.{}()' does not accept type arguments", method));
        }
        match (type_name, method) {
            ("Client", "header") => {
                if args.len() != 2 {
                    return Err("Client.header(name, value) expects 2 String arguments".to_string());
                }
                for (i, label) in [(0, "name"), (1, "value")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!("Client.header {} expects String, got {}", label, args[i].ty));
                    }
                }
                Ok(client_ty)
            }
            ("Client", "bearer" | "base_url") => {
                if args.len() != 1 {
                    return Err(format!("Client.{}() expects 1 String argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Client.{}() expects String, got {}", method, args[0].ty));
                }
                Ok(client_ty)
            }
            ("Client", "timeout_ms") => {
                if args.len() != 1 {
                    return Err("Client.timeout_ms(ms) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("Client.timeout_ms() expects Int, got {}", args[0].ty));
                }
                Ok(client_ty)
            }
            ("Client", "deny_private_addrs") => {
                if args.len() > 1 {
                    return Err(
                        "Client.deny_private_addrs(enabled?: Bool) expects 0 or 1 argument"
                            .to_string(),
                    );
                }
                if let Some(arg) = args.get_mut(0) {
                    self.check_expr(arg, Some(&Type::Bool))?;
                    if arg.ty != Type::Bool {
                        return Err(format!(
                            "Client.deny_private_addrs() expects Bool, got {}",
                            arg.ty
                        ));
                    }
                }
                Ok(client_ty)
            }
            ("Client", "pin_sha256") => {
                if args.len() != 1 {
                    return Err("Client.pin_sha256(pin: String) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Client.pin_sha256() expects String, got {}", args[0].ty));
                }
                Ok(client_ty)
            }
            ("Client", "get" | "delete") => {
                if args.len() != 1 {
                    return Err(format!("Client.{}(path) expects 1 String argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Client.{}() path expects String, got {}", method, args[0].ty));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Client", "post" | "put" | "patch") => {
                if args.len() != 2 {
                    return Err(format!("Client.{}(path, body) expects 2 String arguments", method));
                }
                for (i, label) in [(0, "path"), (1, "body")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!("Client.{} {} expects String, got {}", method, label, args[i].ty));
                    }
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Client", "get_json") => {
                if type_args.len() != 1 || !(1..=2).contains(&args.len()) {
                    return Err("Client.get_json<T>(path, query?) expects 1 type argument and 1 or 2 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Client.get_json path expects String, got {}", args[0].ty));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&str_map))?;
                    if args[1].ty != str_map {
                        return Err(format!("Client.get_json query expects Map<String, String>, got {}", args[1].ty));
                    }
                }
                Ok(Type::union(vec![target_ty, http_err]))
            }
            ("Client", "post_json") => {
                if args.len() != 2 {
                    return Err("Client.post_json(path, body) expects 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Client.post_json path expects String, got {}", args[0].ty));
                }
                self.check_expr(&mut args[1], None)?;
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Client", "request") => {
                if !(2..=4).contains(&args.len()) {
                    return Err("Client.request(method, path, body?, headers?) expects 2 to 4 arguments".to_string());
                }
                for (i, label) in [(0, "method"), (1, "path")] {
                    self.check_expr(&mut args[i], Some(&Type::String))?;
                    if args[i].ty != Type::String {
                        return Err(format!("Client.request {} expects String, got {}", label, args[i].ty));
                    }
                }
                if args.len() >= 3 {
                    self.check_expr(&mut args[2], Some(&Type::String))?;
                    if args[2].ty != Type::String {
                        return Err(format!("Client.request body expects String, got {}", args[2].ty));
                    }
                }
                if args.len() == 4 {
                    self.check_expr(&mut args[3], Some(&str_map))?;
                    if args[3].ty != str_map {
                        return Err(format!("Client.request headers expects Map<String, String>, got {}", args[3].ty));
                    }
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Client", "close") => {
                if !args.is_empty() {
                    return Err("Client.close() takes 0 arguments".to_string());
                }
                Ok(Type::Void)
            }
            ("Client", "pool_stats") => {
                if !args.is_empty() {
                    return Err("Client.pool_stats() takes 0 arguments".to_string());
                }
                Ok(Type::Map(Box::new(Type::String), Box::new(Type::Int)))
            }
            (
                "Router",
                "get" | "post" | "put" | "delete" | "patch" | "options" | "head" | "any",
            ) => {
                if args.len() != 2 {
                    return Err(format!("Router.{}(pattern, handler) expects 2 arguments", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Router.{} pattern expects String, got {}", method, args[0].ty));
                }
                let expected_cb = Type::Function {
                    params: vec![req_ty.clone()],
                    return_type: Box::new(resp_ty.clone()),
                };
                self.check_expr(&mut args[1], Some(&expected_cb))?;
                let Type::Function { params, return_type } = &args[1].ty else {
                    return Err(format!("Router.{} handler must be (Request) -> Response, got {}", method, args[1].ty));
                };
                if params.len() != 1 || params[0] != req_ty || **return_type != resp_ty {
                    return Err(format!(
                        "Router.{} handler must be (Request) -> Response, got {}",
                        method, args[1].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Request", "header" | "param" | "query_param") => {
                if args.len() != 1 {
                    return Err(format!("Request.{}(name: String) expects 1 argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Request.{}() expects String, got {}", method, args[0].ty));
                }
                Ok(Type::Optional(Box::new(Type::String)))
            }
            ("Request", "cookies") => {
                if !args.is_empty() {
                    return Err("Request.cookies() takes 0 arguments".to_string());
                }
                Ok(str_map)
            }
            ("Request", "cookie") => {
                if args.len() != 1 {
                    return Err("Request.cookie(name: String) expects 1 argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Request.cookie() expects String, got {}", args[0].ty));
                }
                Ok(Type::Optional(Box::new(Type::String)))
            }
            ("Request", "form") => {
                if !args.is_empty() {
                    return Err("Request.form() takes 0 arguments".to_string());
                }
                Ok(Type::union(vec![str_map, http_err]))
            }
            ("Request", "form_all") => {
                if !args.is_empty() {
                    return Err("Request.form_all() takes 0 arguments".to_string());
                }
                Ok(Type::union(vec![str_list_map, http_err]))
            }
            ("Request", "multipart") => {
                if args.len() > 2 {
                    return Err(
                        "Request.multipart(max_bytes?: Int, max_parts?: Int) expects 0 to 2 arguments"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "max_bytes"), (1, "max_parts")] {
                    if let Some(arg) = args.get_mut(i) {
                        self.check_expr(arg, Some(&Type::Int))?;
                        if arg.ty != Type::Int {
                            return Err(format!(
                                "Request.multipart {} expects Int, got {}",
                                label, arg.ty
                            ));
                        }
                    }
                }
                Ok(Type::union(vec![multipart_ty, http_err]))
            }
            ("Cookie", "path" | "domain" | "same_site") => {
                if args.len() != 1 {
                    return Err(format!("Cookie.{}(val: String) expects 1 argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Cookie.{}() expects String, got {}", method, args[0].ty));
                }
                Ok(cookie_ty)
            }
            ("Cookie", "max_age") => {
                if args.len() != 1 {
                    return Err("Cookie.max_age(secs: Int) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("Cookie.max_age() expects Int, got {}", args[0].ty));
                }
                Ok(cookie_ty)
            }
            ("Cookie", "http_only" | "secure") => {
                if args.len() != 1 {
                    return Err(format!("Cookie.{}(enabled: Bool) expects 1 Bool argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::Bool))?;
                if args[0].ty != Type::Bool {
                    return Err(format!("Cookie.{}() expects Bool, got {}", method, args[0].ty));
                }
                Ok(cookie_ty)
            }
            ("Response", "set_cookie") => {
                if args.len() != 1 {
                    return Err("Response.set_cookie(cookie: Cookie) expects 1 Cookie argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&cookie_ty))?;
                if args[0].ty != cookie_ty {
                    return Err(format!("Response.set_cookie() expects Cookie, got {}", args[0].ty));
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Response", "clear_cookie") => {
                if !(1..=2).contains(&args.len()) {
                    return Err("Response.clear_cookie(name: String, path?: String) expects 1 or 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Response.clear_cookie name expects String, got {}", args[0].ty));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&Type::String))?;
                    if args[1].ty != Type::String {
                        return Err(format!("Response.clear_cookie path expects String, got {}", args[1].ty));
                    }
                }
                Ok(Type::union(vec![resp_ty, http_err]))
            }
            ("Response", "cookies") => {
                if !args.is_empty() {
                    return Err("Response.cookies() takes 0 arguments".to_string());
                }
                Ok(str_map)
            }
            ("Response", "cookie") => {
                if args.len() != 1 {
                    return Err("Response.cookie(name: String) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Response.cookie() expects String, got {}", args[0].ty));
                }
                Ok(Type::Optional(Box::new(Type::String)))
            }
            ("MultipartForm", "fields_all") => {
                if args.len() != 1 {
                    return Err("MultipartForm.fields_all(name: String) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("MultipartForm.fields_all() expects String, got {}", args[0].ty));
                }
                Ok(Type::List(Box::new(Type::String)))
            }
            ("Router", "before") => {
                if args.len() != 1 {
                    return Err("Router.before(handler) expects 1 function argument".to_string());
                }
                let opt_resp = Type::Optional(Box::new(resp_ty));
                let expected_cb = Type::Function {
                    params: vec![req_ty.clone()],
                    return_type: Box::new(opt_resp.clone()),
                };
                self.check_expr(&mut args[0], Some(&expected_cb))?;
                let Type::Function { params, return_type } = &args[0].ty else {
                    return Err(format!(
                        "Router.before handler must be (Request) -> Response?, got {}",
                        args[0].ty
                    ));
                };
                if params.len() != 1 || params[0] != req_ty || **return_type != opt_resp {
                    return Err(format!(
                        "Router.before handler must be (Request) -> Response?, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "after") => {
                if args.len() != 1 {
                    return Err("Router.after(handler) expects 1 function argument".to_string());
                }
                let expected_cb = Type::Function {
                    params: vec![req_ty.clone(), resp_ty.clone()],
                    return_type: Box::new(resp_ty.clone()),
                };
                self.check_expr(&mut args[0], Some(&expected_cb))?;
                let Type::Function { params, return_type } = &args[0].ty else {
                    return Err(format!(
                        "Router.after handler must be (Request, Response) -> Response, got {}",
                        args[0].ty
                    ));
                };
                if params.len() != 2
                    || params[0] != req_ty
                    || params[1] != resp_ty
                    || **return_type != resp_ty
                {
                    return Err(format!(
                        "Router.after handler must be (Request, Response) -> Response, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "dispatch") => {
                if args.len() != 1 {
                    return Err("Router.dispatch(req) expects 1 Request argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&req_ty))?;
                if args[0].ty != req_ty {
                    return Err(format!("Router.dispatch expects Request, got {}", args[0].ty));
                }
                Ok(resp_ty)
            }
            ("Router", "serve") => {
                if args.len() != 1 {
                    return Err("Router.serve(addr) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Router.serve expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![Type::Void, http_err]))
            }
            ("Router", "stop") => {
                if !args.is_empty() {
                    return Err("Router.stop() takes 0 arguments".to_string());
                }
                Ok(Type::Void)
            }
            ("Router", "workers") => {
                if args.len() != 1 {
                    return Err("Router.workers(count: Int) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("Router.workers expects Int, got {}", args[0].ty));
                }
                Ok(Type::Void)
            }
            ("Router", "timeouts") => {
                if args.len() != 3 {
                    return Err(
                        "Router.timeouts(idle_ms: Int, header_ms: Int, body_ms: Int) expects 3 Int arguments"
                            .to_string(),
                    );
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::Int))?;
                    if arg.ty != Type::Int {
                        return Err(format!(
                            "Router.timeouts argument {} expects Int, got {}",
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::Void)
            }
            ("Router", "max_conns_per_ip") => {
                if args.len() != 1 {
                    return Err(
                        "Router.max_conns_per_ip(limit: Int) expects 1 Int argument".to_string()
                    );
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!(
                        "Router.max_conns_per_ip expects Int, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "max_body") => {
                if args.len() != 1 {
                    return Err("Router.max_body(bytes: Int) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("Router.max_body expects Int, got {}", args[0].ty));
                }
                Ok(Type::Void)
            }
            ("Router", "trusted_proxies") => {
                if args.len() != 1 {
                    return Err(
                        "Router.trusted_proxies(cidrs: [String]) expects 1 [String] argument"
                            .to_string(),
                    );
                }
                let expected = Type::List(Box::new(Type::String));
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!(
                        "Router.trusted_proxies expects [String], got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "rate_limit") => {
                if args.len() != 2 {
                    return Err(
                        "Router.rate_limit(max_requests: Int, window_ms: Int) expects 2 Int arguments"
                            .to_string(),
                    );
                }
                for (i, arg) in args.iter_mut().enumerate() {
                    self.check_expr(arg, Some(&Type::Int))?;
                    if arg.ty != Type::Int {
                        return Err(format!(
                            "Router.rate_limit argument {} expects Int, got {}",
                            i + 1,
                            arg.ty
                        ));
                    }
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Router")))
            }
            ("Router", "compress" | "request_id" | "access_log") => {
                if args.len() > 1 {
                    return Err(format!(
                        "Router.{}(enabled?: Bool) expects 0 or 1 Bool argument",
                        method
                    ));
                }
                if let Some(arg) = args.first_mut() {
                    self.check_expr(arg, Some(&Type::Bool))?;
                    if arg.ty != Type::Bool {
                        return Err(format!("Router.{} expects Bool, got {}", method, arg.ty));
                    }
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Router")))
            }
            ("Router", "metrics") => {
                if args.len() > 1 {
                    return Err(
                        "Router.metrics(path?: String) expects 0 or 1 String argument".to_string(),
                    );
                }
                if let Some(arg) = args.first_mut() {
                    self.check_expr(arg, Some(&Type::String))?;
                    if arg.ty != Type::String {
                        return Err(format!("Router.metrics expects String, got {}", arg.ty));
                    }
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Router")))
            }
            ("Router", "on_start" | "on_stop") => {
                if args.len() != 1 {
                    return Err(format!(
                        "Router.{}(handler) expects 1 function argument",
                        method
                    ));
                }
                let expected_cb = Type::Function {
                    params: Vec::new(),
                    return_type: Box::new(Type::Void),
                };
                self.check_expr(&mut args[0], Some(&expected_cb))?;
                let Type::Function { params, return_type } = &args[0].ty else {
                    return Err(format!(
                        "Router.{} handler must be () -> Void or () -> Void | Error, got {}",
                        method, args[0].ty
                    ));
                };
                if !params.is_empty() || !is_cron_handler_return(return_type, self.checked) {
                    return Err(format!(
                        "Router.{} handler must be () -> Void or () -> Void | Error, got {}",
                        method, args[0].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "ws") => {
                if args.len() != 2 {
                    return Err("Router.ws(pattern, handler) expects 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Router.ws pattern expects String, got {}", args[0].ty));
                }
                let ws_conn_ty = Type::Custom(TypeId::native("cdt.ws", "WsConn"));
                let hint = match &args[1].kind {
                    ExprKind::Closure { params, .. } if params.len() == 2 => Some(Type::Function {
                        params: vec![ws_conn_ty.clone(), req_ty.clone()],
                        return_type: Box::new(Type::Void),
                    }),
                    ExprKind::Closure { .. } => Some(Type::Function {
                        params: vec![ws_conn_ty.clone()],
                        return_type: Box::new(Type::Void),
                    }),
                    _ => None,
                };
                self.check_expr(&mut args[1], hint.as_ref())?;
                let Type::Function { params, return_type } = &args[1].ty else {
                    return Err(format!(
                        "Router.ws handler must be (ws.WsConn) -> Void or (ws.WsConn, http.Request) -> Void, got {}",
                        args[1].ty
                    ));
                };
                let ok_sig = **return_type == Type::Void
                    && (params.as_slice() == [ws_conn_ty.clone()]
                        || params.as_slice() == [ws_conn_ty, req_ty]);
                if !ok_sig {
                    return Err(format!(
                        "Router.ws handler must be (ws.WsConn) -> Void or (ws.WsConn, http.Request) -> Void, got {}",
                        args[1].ty
                    ));
                }
                Ok(Type::Void)
            }
            ("Router", "ws_limits") => {
                if args.len() != 2 {
                    return Err(
                        "Router.ws_limits(max_frame_bytes: Int, max_message_bytes: Int) expects 2 Int arguments"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "max_frame_bytes"), (1, "max_message_bytes")] {
                    self.check_expr(&mut args[i], Some(&Type::Int))?;
                    if args[i].ty != Type::Int {
                        return Err(format!(
                            "Router.ws_limits {} expects Int, got {}",
                            label, args[i].ty
                        ));
                    }
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Router")))
            }
            ("Router", "ws_protocols") => {
                if args.len() != 1 {
                    return Err(
                        "Router.ws_protocols(protocols: [String]) expects 1 [String] argument"
                            .to_string(),
                    );
                }
                let expected = Type::List(Box::new(Type::String));
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!(
                        "Router.ws_protocols expects [String], got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::Custom(TypeId::native("cdt.http", "Router")))
            }
            _ => Err(format!("Type 'http.{}' has no method '.{}()'", type_name, method)),
        }
    }
}

fn extract_http_body_type_name(ty: &Type, checked: &CheckedProgram) -> Option<String> {
    match ty {
        Type::Custom(tid)
            if tid.module == ModuleId::Program
                && checked.struct_by_name.contains_key(&tid.name)
                && !checked.http_query_structs.contains(&tid.name) =>
        {
            Some(tid.name.clone())
        }
        Type::DataEnum(ename) if checked.data_enums.contains_key(ename) => Some(ename.clone()),
        _ => None,
    }
}

pub(crate) fn eval_http_query_default(
    expr: &Expr,
    ty: &Type,
) -> Result<crate::ir::HttpQueryDefault, String> {
    let inner_ty = match ty {
        Type::Optional(inner) => {
            if matches!(expr.kind, ExprKind::Nil) {
                return Ok(crate::ir::HttpQueryDefault::Nil);
            }
            inner.as_ref()
        }
        other => other,
    };
    match (inner_ty, &expr.kind) {
        (Type::String, ExprKind::String(s)) => Ok(crate::ir::HttpQueryDefault::Str(s.clone())),
        (Type::Int, ExprKind::Int(n)) => Ok(crate::ir::HttpQueryDefault::Int(*n)),
        (Type::Int, ExprKind::Unary { op: crate::frontend::ast::UnaryOp::Neg, expr }) => {
            if let ExprKind::Int(n) = expr.kind {
                Ok(crate::ir::HttpQueryDefault::Int(-n))
            } else {
                Err("Default value must be a constant literal".to_string())
            }
        }
        (Type::Float, ExprKind::Float(f)) => Ok(crate::ir::HttpQueryDefault::Float(*f)),
        (Type::Float, ExprKind::Int(n)) => Ok(crate::ir::HttpQueryDefault::Float(*n as f64)),
        (Type::Float, ExprKind::Unary { op: crate::frontend::ast::UnaryOp::Neg, expr }) => {
            match expr.kind {
                ExprKind::Float(f) => Ok(crate::ir::HttpQueryDefault::Float(-f)),
                ExprKind::Int(n) => Ok(crate::ir::HttpQueryDefault::Float(-(n as f64))),
                _ => Err("Default value must be a constant literal".to_string()),
            }
        }
        (Type::Bool, ExprKind::Bool(b)) => Ok(crate::ir::HttpQueryDefault::Bool(*b)),
        _ => Err(format!(
            "@http.query field default must be a constant literal matching '{}'",
            ty
        )),
    }
}

fn validate_http_query_struct(name: &str, checked: &CheckedProgram) -> Result<(), String> {
    let sid = *checked
        .struct_by_name
        .get(name)
        .ok_or_else(|| format!("Unknown @http.query struct '{}'", name))?;
    let st = &checked.structs[sid];
    for f in &st.fields {
        let inner = match &f.ty {
            Type::Optional(inner) => inner.as_ref(),
            other => other,
        };
        if !matches!(inner, Type::String | Type::Int | Type::Float | Type::Bool) {
            return Err(format!(
                "@http.query struct '{}.{}' has unsupported type '{}' (expected String, Int, Float, Bool, or Optional)",
                name, f.name, f.ty
            ));
        }
        if let Some(def) = &f.default {
            eval_http_query_default(def, &f.ty).map_err(|e| {
                format!("@http.query struct '{}.{}': {}", name, f.name, e)
            })?;
        }
    }
    Ok(())
}

fn is_http_auto_resp_leaf(ty: &Type, resp_ty: &Type, checked: &CheckedProgram) -> bool {
    if ty == resp_ty || *ty == Type::Void {
        return true;
    }
    crate::frontend::check::type_to_json_type(ty, checked).is_some()
}

fn validate_http_handler_return_type(
    ret_ty: &Type,
    resp_ty: &Type,
    checked: &CheckedProgram,
    router_name: &str,
    handler_name: &str,
) -> Result<bool, String> {
    if ret_ty == resp_ty {
        return Ok(false);
    }
    let ok = match ret_ty {
        Type::Optional(inner) => is_http_auto_resp_leaf(inner, resp_ty, checked),
        Type::Union(vars) => vars
            .iter()
            .all(|v| is_http_auto_resp_leaf(v, resp_ty, checked)),
        other => is_http_auto_resp_leaf(other, resp_ty, checked),
    };
    if !ok {
        return Err(format!(
            "router '{}' handler '{}' return type '{}' is not http.Response or JSON-serializable (or union thereof)",
            router_name, handler_name, ret_ty
        ));
    }
    Ok(true)
}

pub(crate) fn ensure_http_router_plan(
    checked: &mut CheckedProgram,
    router_name: &str,
    req_ty: &Type,
    resp_ty: &Type,
) -> Result<(), String> {
    if checked.http_router_plans.iter().any(|(n, _)| n == router_name) {
        return Ok(());
    }
    let sid = *checked
        .struct_by_name
        .get(router_name)
        .ok_or_else(|| format!("Unknown router '{}' in cdt.http", router_name))?;
    let st = &checked.structs[sid];
    let mut entries = Vec::new();
    let opt_resp = Type::Optional(Box::new(resp_ty.clone()));
    for f in &st.fields {
        let Some(ann) = &f.router_ann else {
            return Err(format!(
                "Type '{}' is not a 'router' declaration (missing route definitions)",
                router_name
            ));
        };
        match ann.target.as_str() {
            "router.before" => {
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid before handler in router '{}'", router_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if sig.params.len() != 1 || sig.params[0] != *req_ty || sig.return_type != opt_resp {
                    return Err(format!(
                        "router '{}' before handler '{}' must have signature (http.Request) -> http.Response?",
                        router_name, handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Before,
                    handler_name: handler_name.clone(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.after" => {
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid after handler in router '{}'", router_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if sig.params.len() != 2
                    || sig.params[0] != *req_ty
                    || sig.params[1] != *resp_ty
                    || sig.return_type != *resp_ty
                {
                    return Err(format!(
                        "router '{}' after handler '{}' must have signature (http.Request, http.Response) -> http.Response",
                        router_name, handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::After,
                    handler_name: handler_name.clone(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.group_before" => {
                let Some(Expr { kind: ExprKind::String(prefix), .. }) = ann.args.first() else {
                    return Err(format!("Invalid group before prefix in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid group before handler in router '{}'", router_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if sig.params.len() != 1 || sig.params[0] != *req_ty || sig.return_type != opt_resp {
                    return Err(format!(
                        "router '{}' group '{}' before handler '{}' must have signature (http.Request) -> http.Response?",
                        router_name, prefix, handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::GroupBefore(prefix.clone()),
                    handler_name: handler_name.clone(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.group_after" => {
                let Some(Expr { kind: ExprKind::String(prefix), .. }) = ann.args.first() else {
                    return Err(format!("Invalid group after prefix in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid group after handler in router '{}'", router_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if sig.params.len() != 2
                    || sig.params[0] != *req_ty
                    || sig.params[1] != *resp_ty
                    || sig.return_type != *resp_ty
                {
                    return Err(format!(
                        "router '{}' group '{}' after handler '{}' must have signature (http.Request, http.Response) -> http.Response",
                        router_name, prefix, handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::GroupAfter(prefix.clone()),
                    handler_name: handler_name.clone(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.static" => {
                let Some(Expr { kind: ExprKind::String(url_prefix), .. }) = ann.args.first() else {
                    return Err(format!("Invalid static URL prefix in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::String(dir_path), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid static directory in router '{}'", router_name));
                };
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Static(url_prefix.clone(), dir_path.clone()),
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.cors" => {
                let Some(Expr { kind: ExprKind::String(origin), .. }) = ann.args.first() else {
                    return Err(format!("Invalid cors origin in router '{}'", router_name));
                };
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Cors(origin.clone()),
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.rate_limit" => {
                let Some(Expr { kind: ExprKind::String(prefix), .. }) = ann.args.first() else {
                    return Err(format!("Invalid rate_limit prefix in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::Int(max_requests), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid rate_limit count in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::Int(window_ms), .. }) = ann.args.get(2) else {
                    return Err(format!("Invalid rate_limit window in router '{}'", router_name));
                };
                if *max_requests <= 0 || *window_ms <= 0 {
                    return Err(format!(
                        "rate_limit in router '{}' requires positive count and duration",
                        router_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::RateLimit {
                        prefix: (!prefix.is_empty()).then(|| prefix.clone()),
                        max_requests: *max_requests,
                        window_ms: *window_ms,
                    },
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.compress" => {
                let enabled = matches!(ann.args.first(), Some(Expr { kind: ExprKind::Bool(true), .. }));
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Compress(enabled),
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.metrics" => {
                let Some(Expr { kind: ExprKind::String(path), .. }) = ann.args.first() else {
                    return Err(format!("Invalid metrics path in router '{}'", router_name));
                };
                if !path.starts_with('/') {
                    return Err(format!(
                        "metrics path '{}' in router '{}' must start with '/'",
                        path, router_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Metrics(path.clone()),
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.request_id" | "router.access_log" => {
                let enabled = matches!(ann.args.first(), Some(Expr { kind: ExprKind::Bool(true), .. }));
                let kind = if ann.target == "router.request_id" {
                    HttpRouterDeclKind::RequestId(enabled)
                } else {
                    HttpRouterDeclKind::AccessLog(enabled)
                };
                entries.push(HttpRouterDeclEntry {
                    kind,
                    handler_name: String::new(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            "router.on_start" | "router.on_stop" => {
                let is_start = ann.target == "router.on_start";
                let hook_label = if is_start { "on_start" } else { "on_stop" };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid {} handler in router '{}'", hook_label, router_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if !sig.params.is_empty() || !is_cron_handler_return(&sig.return_type, checked) {
                    return Err(format!(
                        "router '{}' {} handler '{}' must have signature () -> Void or () -> Void | Error",
                        router_name, hook_label, handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: if is_start {
                        HttpRouterDeclKind::OnStart
                    } else {
                        HttpRouterDeclKind::OnStop
                    },
                    handler_name: handler_name.clone(),
                    query_struct: None,
                    body_struct: None,
                    guard_handler: None,
                    auto_response: false,
                });
            }
            tag => {
                let Some(method) = tag.strip_prefix("router.") else {
                    continue;
                };
                let Some(Expr { kind: ExprKind::String(pat), .. }) = ann.args.first() else {
                    return Err(format!("Invalid route pattern in router '{}'", router_name));
                };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid route handler in router '{}'", router_name));
                };
                let guard_info = if let Some(Expr { kind: ExprKind::Ident(gname), .. }) = ann.args.get(2) {
                    let gfid = *checked.func_by_name.get(gname).ok_or_else(|| {
                        format!("Unknown guard '{}' in router '{}'", gname, router_name)
                    })?;
                    let gsig = &checked.funcs[gfid as usize];
                    let ctx_ty = match &gsig.return_type {
                        Type::Union(vars) if vars.len() == 2 => {
                            let non_resp: Vec<&Type> = vars.iter().filter(|t| *t != resp_ty).collect();
                            if non_resp.len() == 1 && *non_resp[0] != Type::Void {
                                non_resp[0].clone()
                            } else {
                                return Err(format!(
                                    "router '{}' guard '{}' must return Ctx | http.Response",
                                    router_name, gname
                                ));
                            }
                        }
                        _ => {
                            return Err(format!(
                                "router '{}' guard '{}' must have signature (http.Request) -> Ctx | http.Response",
                                router_name, gname
                            ));
                        }
                    };
                    if gsig.params.len() != 1 || gsig.params[0] != *req_ty {
                        return Err(format!(
                            "router '{}' guard '{}' must have signature (http.Request) -> Ctx | http.Response",
                            router_name, gname
                        ));
                    }
                    Some((gname.clone(), ctx_ty))
                } else {
                    None
                };

                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in router '{}'", handler_name, router_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if method == "ws" {
                    let ws_conn_ty = Type::Custom(TypeId::native("cdt.ws", "WsConn"));
                    let ok = if let Some((ref gname, ref ctx_ty)) = guard_info {
                        if sig.return_type == Type::Void
                            && sig.params.len() == 3
                            && sig.params[0] == ws_conn_ty
                            && sig.params[1] == *req_ty
                            && sig.params[2] == *ctx_ty
                        {
                            true
                        } else {
                            return Err(format!(
                                "router '{}' guarded ws '{}' handler '{}' must have signature (ws.WsConn, http.Request, {}) -> Void (guard '{}')",
                                router_name, pat, handler_name, ctx_ty, gname
                            ));
                        }
                    } else if sig.return_type == Type::Void
                        && (sig.params.as_slice() == [ws_conn_ty.clone()]
                            || sig.params.as_slice() == [ws_conn_ty, req_ty.clone()])
                    {
                        true
                    } else {
                        return Err(format!(
                            "router '{}' ws '{}' handler '{}' must have signature (ws.WsConn) -> Void or (ws.WsConn, http.Request) -> Void",
                            router_name, pat, handler_name
                        ));
                    };
                    if ok {
                        entries.push(HttpRouterDeclEntry {
                            kind: HttpRouterDeclKind::Ws(pat.clone()),
                            handler_name: handler_name.clone(),
                            query_struct: None,
                            body_struct: None,
                            guard_handler: guard_info.map(|(g, _)| g),
                            auto_response: false,
                        });
                    }
                    continue;
                }
                let auto_response = validate_http_handler_return_type(
                    &sig.return_type,
                    resp_ty,
                    checked,
                    router_name,
                    handler_name,
                )?;
                let has_guard = guard_info.is_some();
                let mut sig_ok = !sig.params.is_empty() && sig.params[0] == *req_ty;
                if let Some((_, ref ctx_ty)) = guard_info {
                    sig_ok &= sig.params.len() >= 2 && sig.params.last() == Some(ctx_ty);
                }
                let (query_struct, body_struct) = if sig_ok {
                    let mid_end = sig.params.len() - usize::from(has_guard);
                    let mid = &sig.params[1..mid_end];
                    match mid {
                        [] => (None, None),
                        [p1] => {
                            if let Type::Custom(tid) = p1
                                && tid.module == ModuleId::Program
                                && checked.http_query_structs.contains(&tid.name)
                            {
                                validate_http_query_struct(&tid.name, checked)?;
                                (Some(tid.name.clone()), None)
                            } else if let Some(bname) = extract_http_body_type_name(p1, checked) {
                                (None, Some(bname))
                            } else {
                                sig_ok = false;
                                (None, None)
                            }
                        }
                        [p1, p2] => {
                            if let Type::Custom(tid) = p1
                                && tid.module == ModuleId::Program
                                && checked.http_query_structs.contains(&tid.name)
                                && let Some(bname) = extract_http_body_type_name(p2, checked)
                            {
                                validate_http_query_struct(&tid.name, checked)?;
                                (Some(tid.name.clone()), Some(bname))
                            } else {
                                sig_ok = false;
                                (None, None)
                            }
                        }
                        _ => {
                            sig_ok = false;
                            (None, None)
                        }
                    }
                } else {
                    (None, None)
                };
                if !sig_ok {
                    if let Some((ref gname, ref ctx_ty)) = guard_info {
                        return Err(format!(
                            "router '{}' guarded route '{} {}' handler '{}' must accept (http.Request, [QueryStruct], [BodyStruct], {}) (guard '{}')",
                            router_name,
                            method.to_ascii_uppercase(),
                            pat,
                            handler_name,
                            ctx_ty,
                            gname
                        ));
                    }
                    return Err(format!(
                        "router '{}' route '{} {}' handler '{}' must accept (http.Request, [QueryStruct], [BodyStruct])",
                        router_name,
                        method.to_ascii_uppercase(),
                        pat,
                        handler_name
                    ));
                }
                entries.push(HttpRouterDeclEntry {
                    kind: HttpRouterDeclKind::Route(method.to_string(), pat.clone()),
                    handler_name: handler_name.clone(),
                    query_struct,
                    body_struct,
                    guard_handler: guard_info.map(|(g, _)| g),
                    auto_response,
                });
            }
        }
    }
    checked.http_router_plans.push((router_name.to_string(), entries));
    Ok(())
}

impl Checker<'_> {
    pub(crate) fn check_db_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let db_err = Type::Custom(TypeId::native("cdt.db", "DbError"));
        let db_conn = Type::Custom(TypeId::native("cdt.db", "Connection"));
        let db_param = Type::Custom(TypeId::native("cdt.db", "Param"));
        match sym {
            "DbError" => {
                if !type_args.is_empty() {
                    return Err("DbError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "DbError",
                    &[
                        ("kind", Type::String),
                        ("message", Type::String),
                        ("code", Type::String),
                    ],
                    args,
                    named_args,
                    db_err,
                )
            }
            "connect" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err("db.connect(url) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("db.connect expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![db_conn, db_err]))
            }
            "pool" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.is_empty() || args.len() > 3 {
                    return Err("db.pool(url, max_conns?, idle_timeout_ms?) expects 1 to 3 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("db.pool() url must be String, got {}", args[0].ty));
                }
                for (idx, a) in args.iter_mut().enumerate().skip(1) {
                    self.check_expr(a, Some(&Type::Int))?;
                    if a.ty != Type::Int {
                        return Err(format!("db.pool() argument {} must be Int, got {}", idx + 1, a.ty));
                    }
                }
                let db_pool = Type::Custom(TypeId::native("cdt.db", "Pool"));
                Ok(Type::union(vec![db_pool, db_err]))
            }
            "null" => {
                if !type_args.is_empty() || !named_args.is_empty() || !args.is_empty() {
                    return Err("db.null() takes 0 arguments".to_string());
                }
                Ok(db_param)
            }
            "int" | "float" | "bool" | "text" => {
                if !type_args.is_empty() || !named_args.is_empty() || args.len() != 1 {
                    return Err(format!("db.{}(val) expects 1 argument", sym));
                }
                let expected = match sym {
                    "int" => Type::Int,
                    "float" => Type::Float,
                    "bool" => Type::Bool,
                    _ => Type::String,
                };
                self.check_expr(&mut args[0], Some(&expected))?;
                if args[0].ty != expected {
                    return Err(format!("db.{} expects {}, got {}", sym, expected, args[0].ty));
                }
                Ok(db_param)
            }
            "ddl" => {
                if type_args.len() != 1 {
                    return Err("db.ddl<T>(dialect: String) expects 1 type argument".to_string());
                }
                if args.len() != 1 || !named_args.is_empty() {
                    return Err("db.ddl<T>(dialect: String) expects 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("db.ddl<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("db.ddl<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("db.ddl<T>() dialect expects String, got {}", args[0].ty));
                }
                Ok(Type::String)
            }
            other => Err(format!("Unknown cdt.db symbol '{}'", other)),
        }
    }

    fn check_sql_and_opt_params(
        &mut self,
        method: &str,
        args: &mut [Expr],
    ) -> Result<(), String> {
        if !(1..=2).contains(&args.len()) {
            return Err(format!(
                "Connection.{}(sql, params?) expects 1 or 2 arguments",
                method
            ));
        }
        self.check_expr(&mut args[0], Some(&Type::String))?;
        if args[0].ty != Type::String {
            return Err(format!(
                "Connection.{} sql expects String, got {}",
                method, args[0].ty
            ));
        }
        if args.len() == 2 {
            let expected = Type::List(Box::new(Type::Custom(TypeId::native("cdt.db", "Param"))));
            self.check_expr(&mut args[1], Some(&expected))?;
            if args[1].ty != expected {
                return Err(format!(
                    "Connection.{} params expects [db.Param], got {}",
                    method, args[1].ty
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn check_db_method(
        &mut self,
        type_name: &str,
        method: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
    ) -> Result<Type, String> {
        let db_err = Type::Custom(TypeId::native("cdt.db", "DbError"));
        if type_name == "Pool" {
            if !type_args.is_empty() {
                return Err(format!("db.Pool.{}() does not accept type arguments", method));
            }
            let db_conn = Type::Custom(TypeId::native("cdt.db", "Connection"));
            return match method {
                "acquire" => {
                    if !args.is_empty() {
                        return Err("Pool.acquire() expects 0 arguments".to_string());
                    }
                    Ok(Type::union(vec![db_conn, db_err]))
                }
                "with" => {
                    if args.len() != 1 {
                        return Err("Pool.with(cb) expects 1 callback argument".to_string());
                    }
                    let expected_cb = Type::Function {
                        params: vec![db_conn.clone()],
                        return_type: Box::new(Type::Any),
                    };
                    self.check_expr(&mut args[0], Some(&expected_cb))?;
                    let Type::Function { params, return_type } = args[0].ty.clone() else {
                        return Err(format!("Pool.with() expects (Connection) -> R, got {}", args[0].ty));
                    };
                    if params.len() != 1 || params[0] != db_conn {
                        return Err("Pool.with() callback must accept (db.Connection)".to_string());
                    }
                    let ret = (*return_type).clone();
                    if matches!(ret, Type::Void) {
                        Ok(Type::union(vec![Type::Void, db_err]))
                    } else if let Type::Union(mut vars) = ret {
                        if !vars.contains(&db_err) {
                            vars.push(db_err);
                        }
                        Ok(Type::Union(vars))
                    } else {
                        Ok(Type::union(vec![ret, db_err]))
                    }
                }
                "stats" => {
                    if !args.is_empty() {
                        return Err("Pool.stats() expects 0 arguments".to_string());
                    }
                    Ok(Type::Map(Box::new(Type::String), Box::new(Type::Int)))
                }
                "close" => {
                    if !args.is_empty() {
                        return Err("Pool.close() expects 0 arguments".to_string());
                    }
                    Ok(Type::Void)
                }
                other => Err(format!("db.Pool has no method '.{}()'", other)),
            };
        }
        if type_name != "Connection" {
            return Err(format!("Type 'db.{}' has no method '.{}()'", type_name, method));
        }
        match method {
            "exec" => {
                if !type_args.is_empty() {
                    return Err("Connection.exec() does not accept type arguments".to_string());
                }
                self.check_sql_and_opt_params("exec", args)?;
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "query" | "query_one" => {
                if type_args.len() != 1 {
                    return Err(format!("Connection.{}<T>(sql, params?) expects 1 type argument", method));
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!(
                        "Connection.{}<T>() requires a struct type, got {}",
                        method, target_ty
                    ));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!(
                        "Connection.{}<T>() requires a program struct type, got {}",
                        method, target_ty
                    ));
                }
                self.check_sql_and_opt_params(method, args)?;
                let ok_ty = if method == "query_one" {
                    Type::Optional(Box::new(target_ty))
                } else {
                    Type::List(Box::new(target_ty))
                };
                Ok(Type::union(vec![ok_ty, db_err]))
            }
            "query_rows" => {
                if !type_args.is_empty() {
                    return Err("Connection.query_rows() does not accept type arguments".to_string());
                }
                self.check_sql_and_opt_params("query_rows", args)?;
                let row_map = Type::Map(Box::new(Type::String), Box::new(Type::String));
                Ok(Type::union(vec![Type::List(Box::new(row_map)), db_err]))
            }
            "begin" | "commit" | "rollback" => {
                if !type_args.is_empty() || !args.is_empty() {
                    return Err(format!("Connection.{}() takes 0 arguments", method));
                }
                Ok(Type::union(vec![Type::Void, db_err]))
            }
            "migrate" => {
                if !type_args.is_empty() || !args.is_empty() {
                    return Err("Connection.migrate() takes 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "dialect" => {
                if !type_args.is_empty() || !args.is_empty() {
                    return Err("Connection.dialect() takes 0 arguments".to_string());
                }
                Ok(Type::String)
            }
            "last_insert_id" => {
                if !type_args.is_empty() || !args.is_empty() {
                    return Err("Connection.last_insert_id() takes 0 arguments".to_string());
                }
                Ok(Type::Int)
            }
            "close" => {
                if !type_args.is_empty() || !args.is_empty() {
                    return Err("Connection.close() takes 0 arguments".to_string());
                }
                Ok(Type::Void)
            }
            "create_table" | "drop_table" => {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err(format!("Connection.{}<T>() expects 1 type argument and 0 value arguments", method));
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.{}<T>() requires a struct type, got {}", method, target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.{}<T>() requires a program struct type, got {}", method, target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                Ok(Type::union(vec![Type::Void, db_err]))
            }
            "insert" => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err("Connection.insert<T>(row: T) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.insert<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.insert<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], Some(&target_ty))?;
                if !args[0].ty.is_assignable_to(&target_ty) {
                    return Err(format!("Connection.insert<{}> expects {}, got {}", tid.name, target_ty, args[0].ty));
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "all" => {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err("Connection.all<T>() expects 1 type argument and 0 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.all<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.all<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                Ok(Type::union(vec![Type::List(Box::new(target_ty)), db_err]))
            }
            "find" => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err("Connection.find<T>(id) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.find<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.find<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], None)?;
                Ok(Type::union(vec![Type::Optional(Box::new(target_ty)), db_err]))
            }
            "delete" => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err("Connection.delete<T>(id) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.delete<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.delete<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], None)?;
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "insert_all" => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err("Connection.insert_all<T>(rows) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.insert_all<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.insert_all<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                let list_ty = Type::List(Box::new(target_ty));
                self.check_expr(&mut args[0], Some(&list_ty))?;
                if args[0].ty != list_ty {
                    return Err(format!("Connection.insert_all<T> expects {}, got {}", list_ty, args[0].ty));
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "update" => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err("Connection.update<T>(row: T) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.update<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.update<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], Some(&target_ty))?;
                if !args[0].ty.is_assignable_to(&target_ty) {
                    return Err(format!("Connection.update<{}> expects {}, got {}", tid.name, target_ty, args[0].ty));
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "count" => {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err("Connection.count<T>() expects 1 type argument and 0 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.count<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.count<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "find_by" => {
                if type_args.len() != 1 || args.len() != 2 {
                    return Err("Connection.find_by<T>(column, value) expects 1 type argument and 2 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.find_by<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.find_by<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                let (c_slice, v_slice) = args.split_at_mut(1);
                self.check_expr(&mut c_slice[0], Some(&Type::String))?;
                if c_slice[0].ty != Type::String {
                    return Err(format!(
                        "Connection.find_by<T> column must be String, got {}",
                        c_slice[0].ty
                    ));
                }
                self.check_expr(&mut v_slice[0], None)?;
                Ok(Type::union(vec![Type::List(Box::new(target_ty)), db_err]))
            }
            "from" => {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err("Connection.from<T>() expects 1 type argument and 0 arguments".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("Connection.from<T>() requires a struct type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program || !self.checked.struct_by_name.contains_key(&tid.name) {
                    return Err(format!("Connection.from<T>() requires a program struct type, got {}", target_ty));
                }
                ensure_db_model_plan(self.checked, &tid.name)?;
                Ok(Type::Generic {
                    type_id: TypeId::native("cdt.db", "Query"),
                    type_args: vec![target_ty],
                })
            }
            other => Err(format!("db.Connection has no method '.{}()'", other)),
        }
    }

    pub(crate) fn check_db_query_method(
        &mut self,
        target_type_args: &[Type],
        method: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
    ) -> Result<Type, String> {
        if !type_args.is_empty() {
            return Err(format!("db.Query.{}() does not accept type arguments", method));
        }
        let model_ty = target_type_args
            .first()
            .cloned()
            .unwrap_or(Type::Any);
        let query_ty = Type::Generic {
            type_id: TypeId::native("cdt.db", "Query"),
            type_args: target_type_args.to_vec(),
        };
        let db_err = Type::Custom(TypeId::native("cdt.db", "DbError"));
        match method {
            "select" => {
                if args.len() != 1 {
                    return Err("Query.select(columns) expects 1 argument".to_string());
                }
                let str_list = Type::List(Box::new(Type::String));
                self.check_expr(&mut args[0], Some(&str_list))?;
                if args[0].ty != str_list {
                    return Err(format!("Query.select() expects [String], got {}", args[0].ty));
                }
                Ok(query_ty)
            }
            "where_eq" | "or_where_eq" => {
                if args.len() != 2 {
                    return Err(format!("Query.{}(column, value) expects 2 arguments", method));
                }
                let (c_slice, v_slice) = args.split_at_mut(1);
                self.check_expr(&mut c_slice[0], Some(&Type::String))?;
                if c_slice[0].ty != Type::String {
                    return Err(format!("Query.{}() column must be String, got {}", method, c_slice[0].ty));
                }
                self.check_expr(&mut v_slice[0], None)?;
                Ok(query_ty)
            }
            "where" | "or_where" => {
                if args.len() != 3 {
                    return Err(format!("Query.{}(column, op, value) expects 3 arguments", method));
                }
                let (c_slice, rest) = args.split_at_mut(1);
                let (op_slice, v_slice) = rest.split_at_mut(1);
                self.check_expr(&mut c_slice[0], Some(&Type::String))?;
                if c_slice[0].ty != Type::String {
                    return Err(format!("Query.{}() column must be String, got {}", method, c_slice[0].ty));
                }
                self.check_expr(&mut op_slice[0], Some(&Type::String))?;
                if op_slice[0].ty != Type::String {
                    return Err(format!("Query.{}() operator must be String, got {}", method, op_slice[0].ty));
                }
                self.check_expr(&mut v_slice[0], None)?;
                Ok(query_ty)
            }
            "where_in" | "or_where_in" => {
                if args.len() != 2 {
                    return Err(format!("Query.{}(column, values) expects 2 arguments", method));
                }
                let (c_slice, v_slice) = args.split_at_mut(1);
                self.check_expr(&mut c_slice[0], Some(&Type::String))?;
                if c_slice[0].ty != Type::String {
                    return Err(format!("Query.{}() column must be String, got {}", method, c_slice[0].ty));
                }
                self.check_expr(&mut v_slice[0], None)?;
                if !matches!(v_slice[0].ty, Type::List(_)) {
                    return Err(format!("Query.{}() values must be a List, got {}", method, v_slice[0].ty));
                }
                Ok(query_ty)
            }
            "where_null" | "where_not_null" | "or_where_null" | "or_where_not_null" => {
                if args.len() != 1 {
                    return Err(format!("Query.{}(column) expects 1 argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Query.{}() column must be String, got {}", method, args[0].ty));
                }
                Ok(query_ty)
            }
            "order_by" => {
                if args.is_empty() || args.len() > 2 {
                    return Err("Query.order_by(column, dir?) expects 1 or 2 arguments".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("Query.order_by() column must be String, got {}", args[0].ty));
                }
                if args.len() == 2 {
                    self.check_expr(&mut args[1], Some(&Type::String))?;
                    if args[1].ty != Type::String {
                        return Err(format!("Query.order_by() direction must be String, got {}", args[1].ty));
                    }
                }
                Ok(query_ty)
            }
            "limit" | "offset" => {
                if args.len() != 1 {
                    return Err(format!("Query.{}(n) expects 1 argument", method));
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("Query.{}() expects Int, got {}", method, args[0].ty));
                }
                Ok(query_ty)
            }
            "paginate" => {
                if args.len() != 2 {
                    return Err("Query.paginate(page, per_page) expects 2 arguments".to_string());
                }
                let (p_slice, pp_slice) = args.split_at_mut(1);
                self.check_expr(&mut p_slice[0], Some(&Type::Int))?;
                self.check_expr(&mut pp_slice[0], Some(&Type::Int))?;
                if p_slice[0].ty != Type::Int || pp_slice[0].ty != Type::Int {
                    return Err("Query.paginate(page, per_page) expects Int arguments".to_string());
                }
                Ok(query_ty)
            }
            "and_query" | "or_query" => {
                if args.len() != 1 {
                    return Err(format!("Query.{}(sub_query) expects 1 argument", method));
                }
                self.check_expr(&mut args[0], Some(&query_ty))?;
                if args[0].ty != query_ty {
                    return Err(format!("Query.{}() expects {}, got {}", method, query_ty, args[0].ty));
                }
                Ok(query_ty)
            }
            "to_sql" => {
                if args.len() > 1 {
                    return Err("Query.to_sql(mode?) expects 0 or 1 argument".to_string());
                }
                if args.len() == 1 {
                    self.check_expr(&mut args[0], Some(&Type::String))?;
                    if args[0].ty != Type::String {
                        return Err(format!("Query.to_sql() mode must be String, got {}", args[0].ty));
                    }
                }
                Ok(Type::String)
            }
            "all" => {
                if !args.is_empty() {
                    return Err("Query.all() expects 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::List(Box::new(model_ty)), db_err]))
            }
            "first" => {
                if !args.is_empty() {
                    return Err("Query.first() expects 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Optional(Box::new(model_ty)), db_err]))
            }
            "count" => {
                if !args.is_empty() {
                    return Err("Query.count() expects 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "exists" => {
                if !args.is_empty() {
                    return Err("Query.exists() expects 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Bool, db_err]))
            }
            "delete" => {
                if !args.is_empty() {
                    return Err("Query.delete() expects 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Int, db_err]))
            }
            "rows" => {
                if !args.is_empty() {
                    return Err("Query.rows() expects 0 arguments".to_string());
                }
                let row_ty = Type::Map(Box::new(Type::String), Box::new(Type::Any));
                Ok(Type::union(vec![Type::List(Box::new(row_ty)), db_err]))
            }
            other => Err(format!("db.Query has no method '.{}()'", other)),
        }
    }

    pub(crate) fn check_cron_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let cron_err = Type::Custom(TypeId::native("cdt.cron", "CronError"));
        let sched_ty = Type::Custom(TypeId::native("cdt.cron", "Scheduler"));
        match sym {
            "CronError" => {
                if !type_args.is_empty() {
                    return Err("CronError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "CronError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    cron_err,
                )
            }
            "validate" => {
                if !type_args.is_empty() || args.len() != 1 || !named_args.is_empty() {
                    return Err("cron.validate(expr: String) expects 1 argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("cron.validate() expects String, got {}", args[0].ty));
                }
                Ok(Type::Bool)
            }
            "run" | "start" => {
                if type_args.len() != 1 || !args.is_empty() || !named_args.is_empty() {
                    return Err(format!(
                        "cron.{}<T>() expects 1 schedule type argument and 0 value arguments",
                        sym
                    ));
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("cron.{}<T>() requires a schedule type, got {}", sym, target_ty));
                };
                if tid.module != ModuleId::Program {
                    return Err(format!("cron.{}<T>() requires a program schedule type, got {}", sym, target_ty));
                }
                ensure_cron_schedule_plan(self.checked, &tid.name)?;
                if sym == "run" {
                    Ok(Type::union(vec![Type::Void, cron_err]))
                } else {
                    Ok(Type::union(vec![sched_ty, cron_err]))
                }
            }
            "run_once" => {
                if type_args.len() != 1 || args.len() != 1 || !named_args.is_empty() {
                    return Err("cron.run_once<T>(job: String) expects 1 type argument and 1 argument".to_string());
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("cron.run_once<T>() requires a schedule type, got {}", target_ty));
                };
                if tid.module != ModuleId::Program {
                    return Err(format!("cron.run_once<T>() requires a program schedule type, got {}", target_ty));
                }
                ensure_cron_schedule_plan(self.checked, &tid.name)?;
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("cron.run_once<T>() expects String job name, got {}", args[0].ty));
                }
                Ok(Type::union(vec![Type::Void, cron_err]))
            }
            other => Err(format!("Unknown cdt.cron symbol '{}'", other)),
        }
    }

    pub(crate) fn check_cron_method(
        &mut self,
        type_name: &str,
        method: &str,
        args: &mut [Expr],
    ) -> Result<Type, String> {
        if type_name != "Scheduler" {
            return Err(format!("Type 'cron.{}' has no method '.{}()'", type_name, method));
        }
        match method {
            "stop" => {
                if !args.is_empty() {
                    return Err("Scheduler.stop() takes 0 arguments".to_string());
                }
                Ok(Type::Void)
            }
            "is_running" => {
                if !args.is_empty() {
                    return Err("Scheduler.is_running() takes 0 arguments".to_string());
                }
                Ok(Type::Bool)
            }
            other => Err(format!("cron.Scheduler has no method '.{}()'", other)),
        }
    }
}

fn validate_sql_ident(ident: &str, ctx: &str) -> Result<(), String> {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return Err(format!("Empty SQL identifier in {}", ctx));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "Invalid SQL identifier '{}' in {} (allowed: [a-zA-Z_][a-zA-Z0-9_]*)",
            ident, ctx
        ));
    }
    Ok(())
}

pub(crate) fn ensure_db_model_plan(checked: &mut CheckedProgram, struct_name: &str) -> Result<(), String> {
    let sid = *checked
        .struct_by_name
        .get(struct_name)
        .ok_or_else(|| format!("Unknown struct '{}' in cdt.db", struct_name))?;
    if checked.db_model_plans.iter().any(|m| m.schema_id == sid as u32) {
        return Ok(());
    }
    let st = &checked.structs[sid];
    let table_name = st
        .db_table
        .clone()
        .unwrap_or_else(|| struct_name.to_ascii_lowercase());
    validate_sql_ident(&table_name, &format!("@db.table on '{}'", struct_name))?;
    let mut columns = Vec::with_capacity(st.fields.len());
    for f in &st.fields {
        let base_ty = match &f.ty {
            Type::Optional(inner) => inner.as_ref(),
            other => other,
        };
        if !matches!(base_ty, Type::Int | Type::Float | Type::Bool | Type::String) {
            return Err(format!(
                "DB model '{}' field '{}' has unsupported column type '{}' (supported: Int, Float, Bool, String, and Optionals)",
                struct_name, f.name, f.ty
            ));
        }
        let mut col_name = f.name.clone();
        let mut is_pk = false;
        let mut is_auto = false;
        let mut is_unique = false;
        let mut is_index = false;
        let mut default_sql = None;
        let mut fk = None;
        for ann in &f.db_anns {
            match ann.target.as_str() {
                "db.pk" => is_pk = true,
                "db.auto" => {
                    if *base_ty != Type::Int {
                        return Err(format!(
                            "@db.auto on '{}.{}' requires Int field",
                            struct_name, f.name
                        ));
                    }
                    is_auto = true;
                }
                "db.unique" => is_unique = true,
                "db.index" => is_index = true,
                "db.col" => {
                    let [Expr { kind: ExprKind::String(s), .. }] = ann.args.as_slice() else {
                        return Err(format!("@db.col(...) on '{}.{}' expects 1 String", struct_name, f.name));
                    };
                    validate_sql_ident(s, &format!("@db.col on '{}.{}'", struct_name, f.name))?;
                    col_name = s.clone();
                }
                "db.default" => {
                    let [Expr { kind: ExprKind::String(s), .. }] = ann.args.as_slice() else {
                        return Err(format!("@db.default(...) on '{}.{}' expects 1 String", struct_name, f.name));
                    };
                    if s.contains(';') || s.contains("--") || s.contains("/*") {
                        return Err(format!(
                            "Unsafe SQL default '{}' in @db.default on '{}.{}'",
                            s, struct_name, f.name
                        ));
                    }
                    default_sql = Some(s.clone());
                }
                "db.fk" => {
                    let [Expr { kind: ExprKind::String(s), .. }] = ann.args.as_slice() else {
                        return Err(format!("@db.fk(...) on '{}.{}' expects 1 String ('table.col')", struct_name, f.name));
                    };
                    let Some((t, c)) = s.split_once('.') else {
                        return Err(format!("@db.fk(\"{}\") on '{}.{}' must be 'table.column'", s, struct_name, f.name));
                    };
                    validate_sql_ident(t, &format!("@db.fk table on '{}.{}'", struct_name, f.name))?;
                    validate_sql_ident(c, &format!("@db.fk column on '{}.{}'", struct_name, f.name))?;
                    fk = Some((t.to_string(), c.to_string()));
                }
                other => {
                    return Err(format!(
                        "Unknown DB field annotation '@{}' on '{}.{}'",
                        other, struct_name, f.name
                    ));
                }
            }
        }
        columns.push(crate::ir::DbColumnMeta {
            field_name: f.name.clone(),
            col_name,
            is_pk,
            is_auto,
            is_unique,
            is_index,
            default_sql,
            fk,
        });
    }
    checked.db_model_plans.push(crate::ir::DbModelMeta {
        schema_id: sid as u32,
        table_name,
        columns,
    });
    Ok(())
}

pub(crate) fn ensure_cron_schedule_plan(
    checked: &mut CheckedProgram,
    schedule_name: &str,
) -> Result<(), String> {
    if checked.cron_schedule_plans.iter().any(|(n, _)| n == schedule_name) {
        return Ok(());
    }
    let sid = *checked
        .struct_by_name
        .get(schedule_name)
        .ok_or_else(|| format!("Unknown schedule '{}' in cdt.cron", schedule_name))?;
    let st = &checked.structs[sid];
    let mut entries = Vec::new();
    for f in &st.fields {
        let Some(ann) = &f.router_ann else {
            return Err(format!(
                "Type '{}' is not a 'schedule' declaration (missing job definitions)",
                schedule_name
            ));
        };
        match ann.target.as_str() {
            "schedule.every" => {
                let Some(Expr { kind: ExprKind::String(expr), .. }) = ann.args.first() else {
                    return Err(format!("Invalid cron expression in schedule '{}'", schedule_name));
                };
                crate::native::cron::parse_cron_expr(expr).map_err(|e| {
                    format!("Invalid cron expression '{}' in schedule '{}': {}", expr, schedule_name, e)
                })?;
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid job handler in schedule '{}'", schedule_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in schedule '{}'", handler_name, schedule_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if !sig.params.is_empty() || !is_cron_handler_return(&sig.return_type, checked) {
                    return Err(format!(
                        "schedule '{}' job '{}' must have signature () -> Void or () -> Void | Error",
                        schedule_name, handler_name
                    ));
                }
                entries.push(crate::frontend::check::CronScheduleEntry {
                    name: handler_name.clone(),
                    cron_expr: Some(expr.clone()),
                    interval_ms: None,
                    handler_name: handler_name.clone(),
                });
            }
            "schedule.interval" => {
                let Some(Expr { kind: ExprKind::Int(ms), .. }) = ann.args.first() else {
                    return Err(format!("Invalid interval in schedule '{}'", schedule_name));
                };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid job handler in schedule '{}'", schedule_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown handler '{}' in schedule '{}'", handler_name, schedule_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if !sig.params.is_empty() || !is_cron_handler_return(&sig.return_type, checked) {
                    return Err(format!(
                        "schedule '{}' job '{}' must have signature () -> Void or () -> Void | Error",
                        schedule_name, handler_name
                    ));
                }
                entries.push(crate::frontend::check::CronScheduleEntry {
                    name: handler_name.clone(),
                    cron_expr: None,
                    interval_ms: Some(*ms as u64),
                    handler_name: handler_name.clone(),
                });
            }
            _ => {
                return Err(format!(
                    "Type '{}' is not a 'schedule' declaration",
                    schedule_name
                ));
            }
        }
    }
    checked.cron_schedule_plans.push((schedule_name.to_string(), entries));
    Ok(())
}

pub(crate) fn is_cron_handler_return(ty: &Type, checked: &CheckedProgram) -> bool {
    match ty {
        Type::Void => true,
        Type::Union(vars) => vars
            .iter()
            .all(|v| *v == Type::Void || crate::frontend::check_native::is_error_type(v, checked)),
        _ => false,
    }
}

pub(crate) fn ensure_app_plan(
    checked: &mut CheckedProgram,
    app_name: &str,
) -> Result<(), String> {
    if checked.app_plans.iter().any(|p| p.name == app_name) {
        return Ok(());
    }
    let sid = *checked
        .struct_by_name
        .get(app_name)
        .ok_or_else(|| format!("Unknown app '{}' in cdt.app", app_name))?;
    let anns: Vec<crate::frontend::ast::FieldAnnotation> = {
        let st = &checked.structs[sid];
        if st.fields.is_empty() {
            return Err(format!("Type '{}' is not an 'app' declaration", app_name));
        }
        let mut collected = Vec::with_capacity(st.fields.len());
        for f in &st.fields {
            let Some(ann) = &f.router_ann else {
                return Err(format!("Type '{}' is not an 'app' declaration", app_name));
            };
            if !ann.target.starts_with("app.") {
                return Err(format!("Type '{}' is not an 'app' declaration", app_name));
            }
            collected.push(ann.clone());
        }
        collected
    };

    let mut config_struct: Option<String> = None;
    let mut http_router: Option<String> = None;
    let mut http_addr: Option<String> = None;
    let mut metrics_path: Option<String> = None;
    let mut schedule_name: Option<String> = None;
    let mut grpc_services: Vec<(String, Option<String>)> = Vec::new();
    let mut seen_grpc_services: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_grpc_full_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut explicit_grpc_addr: Option<String> = None;
    let mut shutdown_ms: u64 = 5_000;
    let mut on_start_handlers = Vec::new();
    let mut on_stop_handlers = Vec::new();

    for ann in &anns {
        match ann.target.as_str() {
            "app.config" => {
                let Some(Expr { kind: ExprKind::Ident(cfg_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid config struct in app '{}'", app_name));
                };
                crate::frontend::check_native::ensure_env_load_plan(checked, cfg_name)?;
                config_struct = Some(cfg_name.clone());
            }
            "app.http" => {
                let Some(Expr { kind: ExprKind::Ident(router_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid http router in app '{}'", app_name));
                };
                let Some(Expr { kind: ExprKind::String(addr), .. }) = ann.args.get(1) else {
                    return Err(format!("Invalid http listen address in app '{}'", app_name));
                };
                if addr.trim().is_empty() {
                    return Err(format!("Empty http listen address in app '{}'", app_name));
                }
                let req_ty = Type::Custom(TypeId::native("cdt.http", "Request"));
                let resp_ty = Type::Custom(TypeId::native("cdt.http", "Response"));
                ensure_http_router_plan(checked, router_name, &req_ty, &resp_ty)?;
                http_router = Some(router_name.clone());
                http_addr = Some(addr.clone());
            }
            "app.schedule" => {
                let Some(Expr { kind: ExprKind::Ident(sched_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid schedule in app '{}'", app_name));
                };
                ensure_cron_schedule_plan(checked, sched_name)?;
                schedule_name = Some(sched_name.clone());
            }
            "app.grpc" => {
                let Some(Expr { kind: ExprKind::Ident(svc_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid grpc service in app '{}'", app_name));
                };
                let svc_plan = checked
                    .grpc_services
                    .iter()
                    .find(|s| s.name == *svc_name)
                    .ok_or_else(|| {
                        format!("Unknown gRPC service '{}' in app '{}'", svc_name, app_name)
                    })?;
                if !seen_grpc_services.insert(svc_name.clone()) {
                    return Err(format!(
                        "Duplicate grpc service '{}' in app '{}'",
                        svc_name, app_name
                    ));
                }
                let full_svc = if svc_plan.package.is_empty() {
                    svc_plan.name.clone()
                } else {
                    format!("{}.{}", svc_plan.package, svc_plan.name)
                };
                if !seen_grpc_full_names.insert(full_svc.clone()) {
                    return Err(format!(
                        "Duplicate gRPC full service '{}' in app '{}'",
                        full_svc, app_name
                    ));
                }
                let addr_opt = if let Some(Expr { kind: ExprKind::String(addr), .. }) = ann.args.get(1) {
                    if addr.trim().is_empty() {
                        return Err(format!("Empty grpc listen address in app '{}'", app_name));
                    }
                    if let Some(prev) = &explicit_grpc_addr {
                        if prev != addr {
                            return Err(format!(
                                "Conflicting gRPC listen addresses '{}' and '{}' in app '{}' (v1 supports one listener)",
                                prev, addr, app_name
                            ));
                        }
                    } else {
                        explicit_grpc_addr = Some(addr.clone());
                    }
                    Some(addr.clone())
                } else {
                    None
                };
                grpc_services.push((svc_name.clone(), addr_opt));
            }
            "app.shutdown" => {
                let Some(Expr { kind: ExprKind::Int(ms), .. }) = ann.args.first() else {
                    return Err(format!("Invalid shutdown duration in app '{}'", app_name));
                };
                shutdown_ms = (*ms).max(1) as u64;
            }
            "app.metrics" => {
                let Some(Expr { kind: ExprKind::String(path), .. }) = ann.args.first() else {
                    return Err(format!("Invalid metrics path in app '{}'", app_name));
                };
                if !path.starts_with('/') {
                    return Err(format!(
                        "metrics path '{}' in app '{}' must start with '/'",
                        path, app_name
                    ));
                }
                metrics_path = Some(path.clone());
            }
            "app.on_start" | "app.on_stop" => {
                let is_start = ann.target == "app.on_start";
                let hook_label = if is_start { "on start" } else { "on stop" };
                let Some(Expr { kind: ExprKind::Ident(handler_name), .. }) = ann.args.first() else {
                    return Err(format!("Invalid {} handler in app '{}'", hook_label, app_name));
                };
                let fid = *checked.func_by_name.get(handler_name).ok_or_else(|| {
                    format!("Unknown {} handler '{}' in app '{}'", hook_label, handler_name, app_name)
                })?;
                let sig = &checked.funcs[fid as usize];
                if !sig.params.is_empty() || !is_cron_handler_return(&sig.return_type, checked) {
                    return Err(format!(
                        "app '{}' {} handler '{}' must have signature () -> Void or () -> Void | Error",
                        app_name, hook_label, handler_name
                    ));
                }
                if is_start {
                    on_start_handlers.push(handler_name.clone());
                } else {
                    on_stop_handlers.push(handler_name.clone());
                }
            }
            _ => return Err(format!("Type '{}' is not an 'app' declaration", app_name)),
        }
    }

    if metrics_path.is_some() && http_router.is_none() {
        return Err(format!(
            "app '{}' declares 'metrics' without an 'http' clause",
            app_name
        ));
    }
    if !grpc_services.is_empty() {
        if let (Some(haddr), Some(gaddr)) = (&http_addr, &explicit_grpc_addr) {
            if haddr != gaddr {
                return Err(format!(
                    "app '{}' specifies different addresses for 'http' ('{}') and 'grpc' ('{}') (v1 shares one listener)",
                    app_name, haddr, gaddr
                ));
            }
        } else if http_addr.is_none() && grpc_services.iter().any(|(_, a)| a.is_none()) && explicit_grpc_addr.is_none() {
            return Err(format!(
                "app '{}' declares 'grpc' without an address ('on \"...\"') and without an 'http' clause",
                app_name
            ));
        }
    }

    checked.app_plans.push(crate::frontend::check::AppPlanDecl {
        name: app_name.to_string(),
        config_struct,
        http_router,
        http_addr,
        metrics_path,
        schedule_name,
        grpc_services,
        shutdown_ms,
        on_start_handlers,
        on_stop_handlers,
    });
    Ok(())
}

impl<'a> Checker<'a> {
    pub(crate) fn check_app_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let app_err = Type::Custom(TypeId::native("cdt.app", "AppError"));
        let app_ty = Type::Custom(TypeId::native("cdt.app", "App"));
        match sym {
            "AppError" => {
                if !type_args.is_empty() {
                    return Err("AppError does not accept type arguments".to_string());
                }
                check_fields_ctor(
                    self,
                    "AppError",
                    &[("kind", Type::String), ("message", Type::String)],
                    args,
                    named_args,
                    app_err,
                )
            }
            "run" | "start" => {
                if type_args.len() != 1 || !args.is_empty() || !named_args.is_empty() {
                    return Err(format!(
                        "app.{}<T>() expects 1 app type argument and 0 value arguments",
                        sym
                    ));
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                let Type::Custom(tid) = &target_ty else {
                    return Err(format!("app.{}<T>() requires an app declaration, got {}", sym, target_ty));
                };
                if tid.module != ModuleId::Program {
                    return Err(format!("app.{}<T>() requires a program app declaration, got {}", sym, target_ty));
                }
                ensure_app_plan(self.checked, &tid.name)?;
                if sym == "run" {
                    Ok(Type::union(vec![Type::Void, app_err]))
                } else {
                    Ok(Type::union(vec![app_ty, app_err]))
                }
            }
            other => Err(format!("Unknown cdt.app symbol '{}'", other)),
        }
    }

    pub(crate) fn check_app_method(
        &mut self,
        type_name: &str,
        method: &str,
        args: &mut [Expr],
    ) -> Result<Type, String> {
        if type_name != "App" {
            return Err(format!("Unknown cdt.app method '.{}()' on {}", method, type_name));
        }
        let app_err = Type::Custom(TypeId::native("cdt.app", "AppError"));
        match method {
            "stop" => {
                if !args.is_empty() {
                    return Err("App.stop() takes 0 arguments".to_string());
                }
                Ok(Type::union(vec![Type::Void, app_err]))
            }
            "is_running" => {
                if !args.is_empty() {
                    return Err("App.is_running() takes 0 arguments".to_string());
                }
                Ok(Type::Bool)
            }
            _ => Err(format!("Unknown method '.{}()' on app.App", method)),
        }
    }

    pub(crate) fn check_ws_call(
        &mut self,
        sym: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
        named_args: &mut [NamedArg],
    ) -> Result<Type, String> {
        let ws_conn = Type::Custom(TypeId::native("cdt.ws", "WsConn"));
        let ws_err = Type::Custom(TypeId::native("cdt.ws", "WsError"));
        let str_map = Type::Map(Box::new(Type::String), Box::new(Type::String));

        if !type_args.is_empty() {
            return Err(format!("ws.{} does not accept type arguments", sym));
        }
        match sym {
            "WsError" => check_fields_ctor(
                self,
                "WsError",
                &[("kind", Type::String), ("message", Type::String)],
                args,
                named_args,
                ws_err,
            ),
            "connect" => {
                if !named_args.is_empty() || !(1..=3).contains(&args.len()) {
                    return Err(
                        "ws.connect(url: String, headers?: Map<String, String>, deny_private?: Bool) expects 1 to 3 arguments"
                            .to_string(),
                    );
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("ws.connect url expects String, got {}", args[0].ty));
                }
                if let Some(h) = args.get_mut(1) {
                    self.check_expr(h, Some(&str_map))?;
                    if h.ty != str_map {
                        return Err(format!(
                            "ws.connect headers expects Map<String, String>, got {}",
                            h.ty
                        ));
                    }
                }
                if let Some(dp) = args.get_mut(2) {
                    self.check_expr(dp, Some(&Type::Bool))?;
                    if dp.ty != Type::Bool {
                        return Err(format!(
                            "ws.connect deny_private expects Bool, got {}",
                            dp.ty
                        ));
                    }
                }
                Ok(Type::union(vec![ws_conn, ws_err]))
            }
            other => Err(format!("Unknown cdt.ws symbol '{}'", other)),
        }
    }

    pub(crate) fn check_ws_method(
        &mut self,
        type_name: &str,
        method: &str,
        type_args: &[TypeExpr],
        args: &mut [Expr],
    ) -> Result<Type, String> {
        let ws_err = Type::Custom(TypeId::native("cdt.ws", "WsError"));
        let ws_msg = Type::Custom(TypeId::native("cdt.ws", "WsMessage"));
        if !matches!(
            (type_name, method),
            ("WsConn", "send_json" | "recv_json" | "recv_json_timeout")
        ) && !type_args.is_empty()
        {
            return Err(format!(
                "Method '.{}()' does not accept type arguments",
                method
            ));
        }
        match (type_name, method) {
            ("WsConn", "send_json") => {
                if type_args.len() > 1 || args.len() != 1 {
                    return Err(
                        "WsConn.send_json<T>(val: T) expects optional 1 type argument and 1 value argument"
                            .to_string(),
                    );
                }
                if type_args.len() == 1 {
                    let expected = self.checked.resolve_type_mut(&type_args[0])?;
                    self.check_expr(&mut args[0], Some(&expected))?;
                    if !args[0].ty.is_assignable_to(&expected) {
                        return Err(format!(
                            "WsConn.send_json expects {}, got {}",
                            expected, args[0].ty
                        ));
                    }
                } else {
                    self.check_expr(&mut args[0], None)?;
                }
                if crate::frontend::check_native::type_to_json_type(&args[0].ty, self.checked)
                    .is_none()
                {
                    return Err(format!(
                        "WsConn.send_json: value type {} is not JSON-serializable",
                        args[0].ty
                    ));
                }
                Ok(Type::union(vec![Type::Void, ws_err]))
            }
            ("WsConn", "recv_json") => {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err(
                        "WsConn.recv_json<T>() expects 1 type argument and 0 arguments"
                            .to_string(),
                    );
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                if crate::frontend::check_native::type_to_json_type(&target_ty, self.checked)
                    .is_none()
                {
                    return Err(format!(
                        "WsConn.recv_json: target type {} cannot be decoded from JSON",
                        target_ty
                    ));
                }
                Ok(Type::union(vec![target_ty, Type::Nil, ws_err]))
            }
            ("WsConn", "recv_json_timeout") => {
                if type_args.len() != 1 || args.len() != 1 {
                    return Err(
                        "WsConn.recv_json_timeout<T>(timeout_ms: Int) expects 1 type argument and 1 Int argument"
                            .to_string(),
                    );
                }
                let target_ty = self.checked.resolve_type_mut(&type_args[0])?;
                if crate::frontend::check_native::type_to_json_type(&target_ty, self.checked)
                    .is_none()
                {
                    return Err(format!(
                        "WsConn.recv_json_timeout: target type {} cannot be decoded from JSON",
                        target_ty
                    ));
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!(
                        "WsConn.recv_json_timeout expects Int, got {}",
                        args[0].ty
                    ));
                }
                Ok(Type::union(vec![target_ty, Type::Nil, ws_err]))
            }
            ("WsConn", "send_text") => {
                if args.len() != 1 {
                    return Err("WsConn.send_text(text: String) expects 1 String argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::String))?;
                if args[0].ty != Type::String {
                    return Err(format!("WsConn.send_text expects String, got {}", args[0].ty));
                }
                Ok(Type::union(vec![Type::Void, ws_err]))
            }
            ("WsConn", "send_bytes") => {
                if args.len() != 1 {
                    return Err("WsConn.send_bytes(data: Bytes) expects 1 Bytes argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Bytes))?;
                if args[0].ty != Type::Bytes {
                    return Err(format!("WsConn.send_bytes expects Bytes, got {}", args[0].ty));
                }
                Ok(Type::union(vec![Type::Void, ws_err]))
            }
            ("WsConn", "recv") => {
                if !args.is_empty() {
                    return Err("WsConn.recv() takes 0 arguments".to_string());
                }
                Ok(Type::union(vec![ws_msg, Type::Nil, ws_err]))
            }
            ("WsConn", "recv_timeout") => {
                if args.len() != 1 {
                    return Err("WsConn.recv_timeout(timeout_ms: Int) expects 1 Int argument".to_string());
                }
                self.check_expr(&mut args[0], Some(&Type::Int))?;
                if args[0].ty != Type::Int {
                    return Err(format!("WsConn.recv_timeout expects Int, got {}", args[0].ty));
                }
                Ok(Type::union(vec![ws_msg, Type::Nil, ws_err]))
            }
            ("WsConn", "ping") => {
                if args.len() > 1 {
                    return Err("WsConn.ping(payload?: Bytes) expects 0 or 1 Bytes argument".to_string());
                }
                if let Some(arg) = args.first_mut() {
                    self.check_expr(arg, Some(&Type::Bytes))?;
                    if arg.ty != Type::Bytes {
                        return Err(format!("WsConn.ping expects Bytes, got {}", arg.ty));
                    }
                }
                Ok(Type::union(vec![Type::Void, ws_err]))
            }
            ("WsConn", "close") => {
                if args.len() > 2 {
                    return Err(
                        "WsConn.close(code?: Int, reason?: String) expects 0 to 2 arguments"
                            .to_string(),
                    );
                }
                if let Some(arg) = args.first_mut() {
                    self.check_expr(arg, Some(&Type::Int))?;
                    if arg.ty != Type::Int {
                        return Err(format!("WsConn.close code expects Int, got {}", arg.ty));
                    }
                }
                if let Some(arg) = args.get_mut(1) {
                    self.check_expr(arg, Some(&Type::String))?;
                    if arg.ty != Type::String {
                        return Err(format!("WsConn.close reason expects String, got {}", arg.ty));
                    }
                }
                Ok(Type::union(vec![Type::Void, ws_err]))
            }
            ("WsConn", "is_closed") => {
                if !args.is_empty() {
                    return Err("WsConn.is_closed() takes 0 arguments".to_string());
                }
                Ok(Type::Bool)
            }
            ("WsConn", "path") => {
                if !args.is_empty() {
                    return Err("WsConn.path() takes 0 arguments".to_string());
                }
                Ok(Type::String)
            }
            ("WsConn", "protocol") => {
                if !args.is_empty() {
                    return Err("WsConn.protocol() takes 0 arguments".to_string());
                }
                Ok(Type::Optional(Box::new(Type::String)))
            }
            ("WsConn", "set_limits") => {
                if args.len() != 2 {
                    return Err(
                        "WsConn.set_limits(max_frame_bytes: Int, max_message_bytes: Int) expects 2 Int arguments"
                            .to_string(),
                    );
                }
                for (i, label) in [(0, "max_frame_bytes"), (1, "max_message_bytes")] {
                    self.check_expr(&mut args[i], Some(&Type::Int))?;
                    if args[i].ty != Type::Int {
                        return Err(format!(
                            "WsConn.set_limits {} expects Int, got {}",
                            label, args[i].ty
                        ));
                    }
                }
                Ok(Type::Void)
            }
            ("WsMessage", "is_text" | "is_binary") => {
                if !args.is_empty() {
                    return Err(format!("WsMessage.{}() takes 0 arguments", method));
                }
                Ok(Type::Bool)
            }
            _ => Err(format!("Unknown cdt.ws method '.{}()' on {}", method, type_name)),
        }
    }
}
