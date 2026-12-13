use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::frontend;
use crate::frontend::ast::*;
use crate::frontend::check::{CheckedProgram, stmt_diverges};
use crate::frontend::check_native::is_error_type;
use crate::frontend::lexer::{ESCAPED_CLOSE_BRACE, ESCAPED_OPEN_BRACE, Span};
use crate::frontend::types::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintSeverity {
    Warning,
    Info,
}

impl LintSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            LintSeverity::Warning => "warning",
            LintSeverity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintDiagnostic {
    pub code: &'static str,
    pub severity: LintSeverity,
    pub file: Option<String>,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub help: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LintConfig {
    pub ignored_rules: HashSet<String>,
}

impl LintConfig {
    pub fn from_ignored_csv(items: impl IntoIterator<Item = String>) -> Self {
        let mut ignored_rules = HashSet::new();
        for item in items {
            for part in item.split(',') {
                let rule = part.trim();
                if !rule.is_empty() {
                    ignored_rules.insert(rule.to_string());
                }
            }
        }
        Self { ignored_rules }
    }

    pub fn is_ignored(&self, code: &str) -> bool {
        self.ignored_rules.contains("all") || self.ignored_rules.contains(code)
    }
}

struct Suppressions {
    by_line: HashMap<usize, HashSet<String>>,
}

impl Suppressions {
    fn parse(source: &str) -> Self {
        let mut by_line: HashMap<usize, HashSet<String>> = HashMap::new();
        let lines: Vec<&str> = source.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let Some(pos) = line.find("//") else {
                continue;
            };
            let comment = line[pos + 2..].trim();
            let Some(rest) = comment
                .strip_prefix("lint-ignore:")
                .or_else(|| comment.strip_prefix("lint-ignore "))
            else {
                continue;
            };
            let rules: HashSet<String> = rest
                .split(',')
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .collect();
            if rules.is_empty() {
                continue;
            }
            let target_line = if line[..pos].trim().is_empty() {
                line_no + 1
            } else {
                line_no
            };
            by_line.entry(target_line).or_default().extend(rules);
        }
        Self { by_line }
    }

    fn is_suppressed(&self, line: usize, code: &str) -> bool {
        self.by_line
            .get(&line)
            .is_some_and(|set| set.contains("all") || set.contains(code))
    }
}

struct VarDeclInfo {
    name: String,
    span: Span,
    is_param: bool,
    untyped_var: bool,
    read: bool,
    written: bool,
}

struct ScopeEnv {
    scopes: Vec<HashMap<String, usize>>,
    decls: Vec<VarDeclInfo>,
}

impl ScopeEnv {
    fn new() -> Self {
        Self {
            scopes: vec![HashMap::new()],
            decls: Vec::new(),
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn declare(&mut self, name: String, span: Span, is_param: bool, untyped_var: bool) -> usize {
        let id = self.decls.len();
        self.decls.push(VarDeclInfo {
            name: name.clone(),
            span,
            is_param,
            untyped_var,
            read: false,
            written: false,
        });
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, id);
        }
        id
    }

    fn mark_read(&mut self, name: &str) {
        for scope in self.scopes.iter().rev() {
            if let Some(&id) = scope.get(name) {
                self.decls[id].read = true;
                return;
            }
        }
    }

    fn mark_written(&mut self, name: &str) {
        for scope in self.scopes.iter().rev() {
            if let Some(&id) = scope.get(name) {
                self.decls[id].written = true;
                return;
            }
        }
    }

    fn declare_pattern(&mut self, pat: &Pattern, fallback_span: Span, checked: &CheckedProgram) {
        let span = if pat.span.line > 0 {
            pat.span
        } else {
            fallback_span
        };
        match &pat.kind {
            PatternKind::Ident(name) => {
                if !name.contains('.')
                    && name != "Nil"
                    && name != "Void"
                    && !checked.struct_by_name.contains_key(name)
                {
                    self.declare(name.clone(), span, false, false);
                }
            }
            PatternKind::Type { binding, .. } => {
                self.declare(binding.clone(), span, false, false);
            }
            PatternKind::EnumVariant { bindings, .. } => {
                for (_, v) in bindings {
                    if v != "_" {
                        self.declare(v.clone(), span, false, false);
                    }
                }
            }
            PatternKind::Tuple(pats) | PatternKind::Or(pats) => {
                for p in pats {
                    self.declare_pattern(p, span, checked);
                }
            }
            PatternKind::Wildcard
            | PatternKind::Nil
            | PatternKind::IntLit(_)
            | PatternKind::StringLit(_)
            | PatternKind::BoolLit(_)
            | PatternKind::IntRange { .. } => {}
        }
    }
}

struct Linter<'a> {
    checked: &'a CheckedProgram,
    file: Option<String>,
    config: &'a LintConfig,
    suppressions: Suppressions,
    in_defer: bool,
    diags: Vec<LintDiagnostic>,
}

impl<'a> Linter<'a> {
    fn emit(
        &mut self,
        code: &'static str,
        severity: LintSeverity,
        span: Span,
        message: impl Into<String>,
        help: Option<String>,
    ) {
        if span.line == 0 || self.config.is_ignored(code) || self.suppressions.is_suppressed(span.line, code) {
            return;
        }
        self.diags.push(LintDiagnostic {
            code,
            severity,
            file: self.file.clone(),
            line: span.line,
            col: span.col,
            message: message.into(),
            help,
        });
    }

    fn lint_checked_program(&mut self, program: &Program) {
        for item in &program.items {
            if item.is_imported || item.span.line == 0 {
                continue;
            }
            match &item.kind {
                ItemKind::Func {
                    name, params, body, ..
                } => {
                    if is_synthetic_name(name) && !name.starts_with("__grpc_") {
                        continue;
                    }
                    self.lint_func(params, body);
                }
                ItemKind::Impl { methods, .. } => {
                    for m in methods {
                        if let ItemKind::Func { params, body, .. } = &m.kind {
                            self.lint_func(params, body);
                        }
                    }
                }
                ItemKind::Test {
                    for_binding, body, ..
                } => {
                    if let Some((_, iter_expr)) = for_binding {
                        let mut env = ScopeEnv::new();
                        self.lint_expr(iter_expr, &mut env);
                        env.pop_scope();
                    }
                    self.lint_func(&[], body);
                }
                ItemKind::BeforeEach { body } | ItemKind::AfterEach { body } => {
                    self.lint_func(&[], body);
                }
                ItemKind::Fixture { body, .. } => {
                    self.lint_func(&[], body);
                }
                ItemKind::Job(job) => {
                    self.lint_func(&[], &job.body);
                }
                ItemKind::Migration { up, down, .. } => {
                    self.lint_func(&[], up);
                    self.lint_func(&[], down);
                }
                ItemKind::Const { value, .. } => {
                    let mut env = ScopeEnv::new();
                    self.lint_expr(value, &mut env);
                }
                _ => {}
            }
        }
    }

    fn lint_func(&mut self, params: &[Param], body: &Block) {
        let mut env = ScopeEnv::new();
        for p in params {
            if is_user_ident(&p.name) {
                env.declare(p.name.clone(), p.span, true, false);
            }
            if let Some(def) = &p.default {
                self.lint_expr(def, &mut env);
            }
        }
        self.lint_block(body, &mut env);
        env.pop_scope();

        for decl in env.decls {
            if !is_user_ident(&decl.name) || decl.span.line == 0 {
                continue;
            }
            if !decl.read {
                if decl.is_param {
                    self.emit(
                        "unused-param",
                        LintSeverity::Warning,
                        decl.span,
                        format!("Unused parameter '{}'", decl.name),
                        Some(format!("Prefix with '_' ('_{}') if intentionally unused", decl.name)),
                    );
                } else {
                    self.emit(
                        "unused-var",
                        LintSeverity::Warning,
                        decl.span,
                        format!("Unused variable '{}'", decl.name),
                        Some(format!("Prefix with '_' ('_{}') or remove it", decl.name)),
                    );
                }
            } else if decl.untyped_var && !decl.written {
                self.emit(
                    "unnecessary-mut",
                    LintSeverity::Warning,
                    decl.span,
                    format!("Variable '{}' is declared with 'var' but never reassigned", decl.name),
                    Some(format!("Use ':=' instead of 'var {} = ...'", decl.name)),
                );
            }
        }
    }

    fn lint_block(&mut self, block: &Block, env: &mut ScopeEnv) {
        env.push_scope();
        self.lint_block_stmts(&block.stmts, env);
        env.pop_scope();
    }

    fn lint_block_stmts(&mut self, stmts: &[Stmt], env: &mut ScopeEnv) {
        let mut terminated = false;
        let mut reported_unreachable = false;
        for stmt in stmts {
            if terminated && !reported_unreachable && stmt.span.line > 0 {
                self.emit(
                    "unreachable-code",
                    LintSeverity::Warning,
                    stmt.span,
                    "Unreachable statement after diverging control flow",
                    Some("Remove dead statements after 'return', 'break', 'continue', or 'fail'".to_string()),
                );
                reported_unreachable = true;
            }
            self.lint_stmt(stmt, env);
            if stmt_diverges(stmt) {
                terminated = true;
            }
        }
    }

    fn lint_stmt(&mut self, stmt: &Stmt, env: &mut ScopeEnv) {
        match &stmt.kind {
            StmtKind::Define { name, value } => {
                self.lint_expr(value, env);
                env.declare(name.clone(), stmt.span, false, false);
            }
            StmtKind::VarDecl { name, ty, init } => {
                if let Some(init_expr) = init {
                    self.lint_expr(init_expr, env);
                }
                let untyped_var = ty.is_none() && init.is_some();
                env.declare(name.clone(), stmt.span, false, untyped_var);
            }
            StmtKind::DestructureDefine { pattern, value } => {
                self.lint_expr(value, env);
                env.declare_pattern(pattern, stmt.span, self.checked);
            }
            StmtKind::Assign { target, op, value } => {
                let mut cur = target;
                let mut root_name: Option<&str> = None;
                loop {
                    match &cur.kind {
                        ExprKind::Ident(name) => {
                            root_name = Some(name.as_str());
                            env.mark_written(name);
                            break;
                        }
                        ExprKind::Member { target: inner, .. } => cur = inner,
                        ExprKind::Index { target: inner, index } => {
                            self.lint_expr(index, env);
                            cur = inner;
                        }
                        _ => {
                            self.lint_expr(cur, env);
                            break;
                        }
                    }
                }
                if let ExprKind::Ident(name) = &target.kind {
                    if op.is_none()
                        && let ExprKind::Binary {
                            op: bin_op @ (BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod),
                            left,
                            right: _,
                        } = &value.kind
                        && let ExprKind::Ident(lhs_name) = &left.kind
                        && lhs_name == name
                        && target.span != left.span
                        && target.span.line > 0
                    {
                        let compound = match bin_op {
                            BinaryOp::Add => "+=",
                            BinaryOp::Sub => "-=",
                            BinaryOp::Mul => "*=",
                            BinaryOp::Div => "/=",
                            BinaryOp::Mod => "%=",
                            _ => unreachable!(),
                        };
                        self.emit(
                            "prefer-compound-assign",
                            LintSeverity::Info,
                            stmt.span,
                            format!("Assignment can use compound operator '{compound}'"),
                            Some(format!("Replace with '{name} {compound} ...'")),
                        );
                    }
                    if let ExprKind::Binary { left, right, .. } = &value.kind
                        && left.span == target.span
                    {
                        self.lint_expr(right, env);
                    } else {
                        self.lint_expr(value, env);
                    }
                } else {
                    if op.is_some()
                        && let Some(root) = root_name
                    {
                        env.mark_read(root);
                    }
                    self.lint_expr(value, env);
                }
            }
            StmtKind::Return(Some(expr)) => {
                self.lint_expr(expr, env);
            }
            StmtKind::Return(None) | StmtKind::Break | StmtKind::Continue => {}
            StmtKind::Expr(expr) => {
                if !self.in_defer && type_contains_error(&expr.ty, self.checked) {
                    self.emit(
                        "discarded-error",
                        LintSeverity::Warning,
                        stmt.span,
                        format!(
                            "Discarded fallible expression of type '{}'; error value is silently ignored",
                            expr.ty
                        ),
                        Some("Handle with '?', 'switch', or bind explicitly (e.g. '_res := ...')".to_string()),
                    );
                }
                self.lint_expr(expr, env);
            }
            StmtKind::If {
                condition,
                then_block,
                else_block,
            } => {
                self.lint_expr(condition, env);
                if then_block.stmts.is_empty() && stmt.span.line > 0 {
                    self.emit(
                        "empty-block",
                        LintSeverity::Warning,
                        then_block.span,
                        "Empty 'if' block",
                        Some("Add logic or remove the empty branch".to_string()),
                    );
                }
                self.lint_block(then_block, env);
                if let Some(eb) = else_block {
                    if eb.stmts.is_empty() && eb.span.line > 0 {
                        self.emit(
                            "empty-block",
                            LintSeverity::Warning,
                            eb.span,
                            "Empty 'else' block",
                            Some("Remove the unused 'else' block".to_string()),
                        );
                    }
                    self.lint_block(eb, env);
                }
            }
            StmtKind::IfLet {
                name,
                value,
                then_block,
                else_block,
            } => {
                self.lint_expr(value, env);
                if then_block.stmts.is_empty() {
                    self.emit(
                        "empty-block",
                        LintSeverity::Warning,
                        then_block.span,
                        "Empty 'if' block",
                        None,
                    );
                }
                env.push_scope();
                env.declare(name.clone(), stmt.span, false, false);
                self.lint_block_stmts(&then_block.stmts, env);
                env.pop_scope();
                if let Some(eb) = else_block {
                    if eb.stmts.is_empty() {
                        self.emit(
                            "empty-block",
                            LintSeverity::Warning,
                            eb.span,
                            "Empty 'else' block",
                            Some("Remove the unused 'else' block".to_string()),
                        );
                    }
                    self.lint_block(eb, env);
                }
            }
            StmtKind::Guard {
                condition,
                else_block,
            } => {
                self.lint_expr(condition, env);
                self.lint_block(else_block, env);
            }
            StmtKind::GuardLet {
                name,
                value,
                else_block,
            } => {
                self.lint_expr(value, env);
                self.lint_block(else_block, env);
                env.declare(name.clone(), stmt.span, false, false);
            }
            StmtKind::ForIn {
                pattern,
                iterable,
                body,
            } => {
                self.lint_expr(iterable, env);
                if body.stmts.is_empty() {
                    self.emit(
                        "empty-block",
                        LintSeverity::Warning,
                        body.span,
                        "Empty 'for' loop body",
                        None,
                    );
                }
                env.push_scope();
                env.declare_pattern(pattern, stmt.span, self.checked);
                self.lint_block_stmts(&body.stmts, env);
                env.pop_scope();
            }
            StmtKind::While { condition, body } => {
                self.lint_expr(condition, env);
                if body.stmts.is_empty() {
                    self.emit(
                        "empty-block",
                        LintSeverity::Warning,
                        body.span,
                        "Empty 'while' loop body",
                        None,
                    );
                }
                self.lint_block(body, env);
            }
            StmtKind::Switch { expr, cases } => {
                self.lint_expr(expr, env);
                for case in cases {
                    env.push_scope();
                    env.declare_pattern(&case.pattern, case.span, self.checked);
                    self.lint_block_stmts(&case.body.stmts, env);
                    env.pop_scope();
                }
            }
            StmtKind::Defer(block) => {
                let prev = self.in_defer;
                self.in_defer = true;
                self.lint_block(block, env);
                self.in_defer = prev;
            }
            StmtKind::Spawn(block) => {
                self.lint_block(block, env);
            }
        }
    }

    fn lint_expr(&mut self, expr: &Expr, env: &mut ScopeEnv) {
        match &expr.kind {
            ExprKind::Ident(name) => env.mark_read(name),
            ExprKind::Binary { op, left, right } => {
                if matches!(
                    op,
                    BinaryOp::Eq
                        | BinaryOp::NotEq
                        | BinaryOp::Lt
                        | BinaryOp::LtEq
                        | BinaryOp::Gt
                        | BinaryOp::GtEq
                ) && is_pure_comparable(left)
                    && expr_structurally_eq(left, right)
                {
                    self.emit(
                        "self-comparison",
                        LintSeverity::Warning,
                        expr.span,
                        "Comparing an expression to itself is always constant",
                        Some("Check whether the right-hand side was meant to be another variable or field".to_string()),
                    );
                }
                if matches!(op, BinaryOp::Eq | BinaryOp::NotEq)
                    && (matches!(left.kind, ExprKind::Bool(_)) || matches!(right.kind, ExprKind::Bool(_)))
                    && (left.ty == Type::Bool || matches!(left.kind, ExprKind::Bool(_)))
                {
                    let negated = (*op == BinaryOp::Eq
                        && matches!(
                            (&left.kind, &right.kind),
                            (ExprKind::Bool(false), _) | (_, ExprKind::Bool(false))
                        ))
                        || (*op == BinaryOp::NotEq
                            && matches!(
                                (&left.kind, &right.kind),
                                (ExprKind::Bool(true), _) | (_, ExprKind::Bool(true))
                            ));
                    let hint = if negated {
                        "Use '!cond' instead of comparing directly to a boolean literal"
                    } else {
                        "Use the boolean expression directly without '== true' / '!= false'"
                    };
                    self.emit(
                        "redundant-bool",
                        LintSeverity::Info,
                        expr.span,
                        "Redundant comparison with boolean literal",
                        Some(hint.to_string()),
                    );
                }
                self.lint_expr(left, env);
                self.lint_expr(right, env);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Try(inner)
            | ExprKind::Member { target: inner, .. }
            | ExprKind::OptionalMember { target: inner, .. } => {
                self.lint_expr(inner, env);
            }
            ExprKind::List(es) | ExprKind::Tuple(es) => {
                for e in es {
                    self.lint_expr(e, env);
                }
            }
            ExprKind::MapLit(entries) => {
                for (k, v) in entries {
                    self.lint_expr(k, env);
                    self.lint_expr(v, env);
                }
            }
            ExprKind::Index { target, index } => {
                self.lint_expr(target, env);
                self.lint_expr(index, env);
            }
            ExprKind::Call {
                callee,
                args,
                named_args,
                ..
            } => {
                if let ExprKind::Member { target, field } = &callee.kind
                    && let ExprKind::Ident(obj) = &target.kind
                    && obj == "Map"
                    && field == "from"
                    && args.len() == 1
                    && let ExprKind::List(items) = &args[0].kind
                    && !items.is_empty()
                    && items
                        .iter()
                        .all(|it| matches!(&it.kind, ExprKind::Tuple(ts) if ts.len() == 2))
                {
                    self.emit(
                        "prefer-map-literal",
                        LintSeverity::Info,
                        expr.span,
                        "Map.from([...]) can be written concisely as a map literal",
                        Some("Use '[k: v, ...]' literal syntax".to_string()),
                    );
                }
                self.lint_expr(callee, env);
                for a in args {
                    self.lint_expr(a, env);
                }
                for na in named_args {
                    self.lint_expr(&na.value, env);
                }
            }
            ExprKind::Closure { params, body, .. } => {
                env.push_scope();
                for p in params {
                    let pid = if is_user_ident(&p.name) {
                        Some(env.declare(p.name.clone(), p.span, true, false))
                    } else {
                        None
                    };
                    if let Some(def) = &p.default {
                        self.lint_expr(def, env);
                    }
                    let _ = pid;
                }
                self.lint_block_stmts(&body.stmts, env);
                // Inspect closure parameter usage before popping closure scope
                for p in params {
                    if is_user_ident(&p.name)
                        && let Some(&id) = env.scopes.last().and_then(|s| s.get(&p.name))
                        && !env.decls[id].read
                    {
                        self.emit(
                            "unused-param",
                            LintSeverity::Warning,
                            p.span,
                            format!("Unused closure parameter '{}'", p.name),
                            Some(format!("Prefix with '_' ('_{}') if intentionally unused", p.name)),
                        );
                    }
                }
                env.pop_scope();
            }
            ExprKind::Spawn(body) => {
                env.push_scope();
                self.lint_block_stmts(&body.stmts, env);
                env.pop_scope();
            }
            ExprKind::Await(inner) => self.lint_expr(inner, env),
            ExprKind::IfExpr {
                binding,
                condition,
                then_block,
                else_block,
            } => {
                if binding.is_none()
                    && is_single_bool_lit(then_block, true)
                    && is_single_bool_lit(else_block, false)
                {
                    self.emit(
                        "redundant-bool",
                        LintSeverity::Info,
                        expr.span,
                        "Redundant 'if cond { true } else { false }' expression",
                        Some("Return or use the boolean condition directly".to_string()),
                    );
                } else if binding.is_none()
                    && is_single_bool_lit(then_block, false)
                    && is_single_bool_lit(else_block, true)
                {
                    self.emit(
                        "redundant-bool",
                        LintSeverity::Info,
                        expr.span,
                        "Redundant 'if cond { false } else { true }' expression",
                        Some("Use '!cond' instead".to_string()),
                    );
                }
                self.lint_expr(condition, env);
                env.push_scope();
                if let Some(b) = binding {
                    env.declare(b.clone(), expr.span, false, false);
                }
                self.lint_block_stmts(&then_block.stmts, env);
                env.pop_scope();
                self.lint_block(else_block, env);
            }
            ExprKind::SwitchExpr { expr: scr, cases } => {
                self.lint_expr(scr, env);
                for case in cases {
                    env.push_scope();
                    env.declare_pattern(&case.pattern, case.span, self.checked);
                    self.lint_block_stmts(&case.body.stmts, env);
                    env.pop_scope();
                }
            }
            ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::String(_)
            | ExprKind::Bool(_)
            | ExprKind::Nil => {}
        }
    }

    fn lint_raw_source(&mut self, raw_prog: &Program) {
        // 1. Scan for SQL string interpolation & collect referenced root symbols for unused-import.
        let mut used_roots: HashSet<String> = HashSet::new();
        for item in &raw_prog.items {
            if item.is_imported {
                continue;
            }
            self.scan_raw_item(item, &mut used_roots);
        }

        // 2. Flag unused imports.
        for item in &raw_prog.items {
            let ItemKind::Import { alias, names, .. } = &item.kind else {
                continue;
            };
            if let Some(a) = alias {
                if !a.starts_with('_') && !used_roots.contains(a) {
                    self.emit(
                        "unused-import",
                        LintSeverity::Warning,
                        item.span,
                        format!("Unused import alias '{}'", a),
                        Some("Remove the unused import or prefix alias with '_'".to_string()),
                    );
                }
            } else {
                for spec in names {
                    let bound = if spec.alias.is_empty() {
                        spec.name.as_str()
                    } else {
                        spec.alias.as_str()
                    };
                    if !bound.starts_with('_') && !used_roots.contains(bound) {
                        self.emit(
                            "unused-import",
                            LintSeverity::Warning,
                            item.span,
                            format!("Unused import '{}'", bound),
                            Some("Remove the unused import specifier".to_string()),
                        );
                    }
                }
            }
        }
    }

    fn scan_raw_item(&mut self, item: &Item, used: &mut HashSet<String>) {
        for ann in &item.annotations {
            if let Some(root) = ann.target.split('.').next() {
                used.insert(root.to_string());
            }
            for arg in &ann.args {
                self.scan_raw_expr(arg, used);
            }
        }
        match &item.kind {
            ItemKind::Func {
                params,
                return_type,
                body,
                ..
            } => {
                for p in params {
                    collect_type_expr_roots(&p.ty, used);
                    if let Some(d) = &p.default {
                        self.scan_raw_expr(d, used);
                    }
                }
                if let Some(rt) = return_type {
                    collect_type_expr_roots(rt, used);
                }
                self.scan_raw_block(body, used);
            }
            ItemKind::Struct { fields, .. } | ItemKind::Error { fields, .. } => {
                for f in fields {
                    collect_type_expr_roots(&f.ty, used);
                    for ann in &f.annotations {
                        if let Some(root) = ann.target.split('.').next() {
                            used.insert(root.to_string());
                        }
                        for arg in &ann.args {
                            self.scan_raw_expr(arg, used);
                        }
                    }
                    if let Some(def) = &f.default {
                        self.scan_raw_expr(def, used);
                    }
                }
            }
            ItemKind::Interface { methods, .. } => {
                for m in methods {
                    for p in &m.params {
                        collect_type_expr_roots(&p.ty, used);
                    }
                    if let Some(rt) = &m.return_type {
                        collect_type_expr_roots(rt, used);
                    }
                }
            }
            ItemKind::Impl {
                type_bounds,
                interface_name,
                target_type,
                methods,
                ..
            } => {
                for (_, bounds) in type_bounds {
                    for b in bounds {
                        used.insert(b.clone());
                    }
                }
                if let Some(iface) = interface_name {
                    used.insert(iface.clone());
                }
                collect_type_expr_roots(target_type, used);
                for m in methods {
                    self.scan_raw_item(m, used);
                }
            }
            ItemKind::TypeAlias { target, .. } => collect_type_expr_roots(target, used),
            ItemKind::Const { ty, value, .. } => {
                if let Some(t) = ty {
                    collect_type_expr_roots(t, used);
                }
                self.scan_raw_expr(value, used);
            }
            ItemKind::Enum { variants, .. } => {
                for v in variants {
                    for f in &v.fields {
                        collect_type_expr_roots(&f.ty, used);
                    }
                }
            }
            ItemKind::ExportList { names } => {
                for spec in names {
                    used.insert(spec.name.clone());
                }
            }
            ItemKind::Migration { up, down, .. } => {
                self.scan_raw_block(up, used);
                self.scan_raw_block(down, used);
            }
            ItemKind::Test {
                for_binding, body, ..
            } => {
                if let Some((_, iter_expr)) = for_binding {
                    self.scan_raw_expr(iter_expr, used);
                }
                self.scan_raw_block(body, used);
            }
            ItemKind::BeforeEach { body } | ItemKind::AfterEach { body } => {
                self.scan_raw_block(body, used);
            }
            ItemKind::Fixture {
                return_type, body, ..
            } => {
                collect_type_expr_roots(return_type, used);
                self.scan_raw_block(body, used);
            }
            ItemKind::Job(job) => {
                if let Some(rt) = &job.return_type {
                    collect_type_expr_roots(rt, used);
                }
                self.scan_raw_block(&job.body, used);
            }
            ItemKind::Service(svc) => {
                for m in &svc.methods {
                    for p in &m.params {
                        collect_type_expr_roots(&p.ty, used);
                    }
                    if let Some(rt) = &m.ret_type {
                        collect_type_expr_roots(rt, used);
                    }
                    if m.ret_stream {
                        self.warn_inline_stream_loop_send(&svc.name, &m.name, &m.body);
                    }
                    self.scan_raw_block(&m.body, used);
                }
            }
            ItemKind::Query(q) => {
                used.insert(q.model_name.clone());
                for p in &q.params {
                    collect_type_expr_roots(&p.ty, used);
                    if let Some(d) = &p.default {
                        self.scan_raw_expr(d, used);
                    }
                }
                if let Some(rt) = &q.return_type {
                    collect_type_expr_roots(rt, used);
                }
                if let Some(pred) = &q.where_pred {
                    self.scan_raw_query_pred(pred, used);
                }
                if let Some(lim) = &q.limit {
                    self.scan_raw_expr(lim, used);
                }
                if let Some(off) = &q.offset {
                    self.scan_raw_expr(off, used);
                }
            }
            ItemKind::Import { .. } => {}
        }
    }

    fn warn_inline_stream_loop_send(&mut self, svc_name: &str, rpc_name: &str, block: &Block) {
        fn find_loop_send_span(block: &Block, loop_depth: usize) -> Option<Span> {
            for stmt in &block.stmts {
                match &stmt.kind {
                    StmtKind::Spawn(_) => continue,
                    StmtKind::Return(_) => return None,
                    StmtKind::While { body, .. } | StmtKind::ForIn { body, .. } => {
                        if let Some(sp) = find_loop_send_span(body, loop_depth + 1) {
                            return Some(sp);
                        }
                    }
                    StmtKind::If {
                        then_block,
                        else_block,
                        ..
                    }
                    | StmtKind::IfLet {
                        then_block,
                        else_block,
                        ..
                    } => {
                        if let Some(sp) = find_loop_send_span(then_block, loop_depth) {
                            return Some(sp);
                        }
                        if let Some(eb) = else_block
                            && let Some(sp) = find_loop_send_span(eb, loop_depth)
                        {
                            return Some(sp);
                        }
                    }
                    StmtKind::Guard { else_block, .. }
                    | StmtKind::GuardLet { else_block, .. } => {
                        if let Some(sp) = find_loop_send_span(else_block, loop_depth) {
                            return Some(sp);
                        }
                    }
                    StmtKind::Switch { cases, .. } => {
                        for c in cases {
                            if let Some(sp) = find_loop_send_span(&c.body, loop_depth) {
                                return Some(sp);
                            }
                        }
                    }
                    StmtKind::Expr(expr)
                    | StmtKind::Define { value: expr, .. }
                    | StmtKind::DestructureDefine { value: expr, .. } => {
                        if loop_depth > 0 && expr_calls_send(expr) {
                            return Some(expr.span);
                        }
                    }
                    StmtKind::VarDecl { init: Some(expr), .. }
                    | StmtKind::Assign { value: expr, .. }
                        if loop_depth > 0 && expr_calls_send(expr) =>
                    {
                        return Some(expr.span);
                    }
                    _ => {}
                }
            }
            None
        }

        fn expr_calls_send(expr: &Expr) -> bool {
            match &expr.kind {
                ExprKind::Call { callee, args, .. } => {
                    if let ExprKind::Member { field, .. } = &callee.kind
                        && field == "send"
                    {
                        return true;
                    }
                    expr_calls_send(callee) || args.iter().any(expr_calls_send)
                }
                ExprKind::Unary { expr, .. } | ExprKind::Try(expr) => expr_calls_send(expr),
                ExprKind::Binary { left, right, .. } => {
                    expr_calls_send(left) || expr_calls_send(right)
                }
                _ => false,
            }
        }

        if let Some(sp) = find_loop_send_span(block, 0) {
            self.emit(
                "grpc-stream-blocking-send",
                LintSeverity::Warning,
                sp,
                format!(
                    "Calling 'send()' in a loop before 'return' inside streaming RPC '{}.{}' can deadlock on bounded channels",
                    svc_name, rpc_name
                ),
                Some("Move the producer loop into 'spawn { ... }' and return the channel immediately".to_string()),
            );
        }
    }

    fn scan_raw_query_pred(&mut self, pred: &QueryPredicate, used: &mut HashSet<String>) {
        match pred {
            QueryPredicate::And(a, b) | QueryPredicate::Or(a, b) => {
                self.scan_raw_query_pred(a, used);
                self.scan_raw_query_pred(b, used);
            }
            QueryPredicate::Cmp { value, .. } => self.scan_raw_expr(value, used),
        }
    }

    fn scan_raw_block(&mut self, block: &Block, used: &mut HashSet<String>) {
        for s in &block.stmts {
            self.scan_raw_stmt(s, used);
        }
    }

    fn scan_raw_stmt(&mut self, stmt: &Stmt, used: &mut HashSet<String>) {
        match &stmt.kind {
            StmtKind::Define { value, .. }
            | StmtKind::DestructureDefine { value, .. }
            | StmtKind::Expr(value)
            | StmtKind::Return(Some(value)) => self.scan_raw_expr(value, used),
            StmtKind::VarDecl { ty, init, .. } => {
                if let Some(t) = ty {
                    collect_type_expr_roots(t, used);
                }
                if let Some(e) = init {
                    self.scan_raw_expr(e, used);
                }
            }
            StmtKind::Assign { target, op: _, value } => {
                self.scan_raw_expr(target, used);
                self.scan_raw_expr(value, used);
            }
            StmtKind::If {
                condition,
                then_block,
                else_block,
            }
            | StmtKind::IfLet {
                value: condition,
                then_block,
                else_block,
                ..
            } => {
                self.scan_raw_expr(condition, used);
                self.scan_raw_block(then_block, used);
                if let Some(eb) = else_block {
                    self.scan_raw_block(eb, used);
                }
            }
            StmtKind::Guard {
                condition,
                else_block,
            }
            | StmtKind::GuardLet {
                value: condition,
                else_block,
                ..
            } => {
                self.scan_raw_expr(condition, used);
                self.scan_raw_block(else_block, used);
            }
            StmtKind::ForIn { iterable, body, .. } => {
                self.scan_raw_expr(iterable, used);
                self.scan_raw_block(body, used);
            }
            StmtKind::While { condition, body } => {
                self.scan_raw_expr(condition, used);
                self.scan_raw_block(body, used);
            }
            StmtKind::Switch { expr, cases } => {
                self.scan_raw_expr(expr, used);
                for c in cases {
                    collect_pattern_roots(&c.pattern, used);
                    self.scan_raw_block(&c.body, used);
                }
            }
            StmtKind::Defer(b) | StmtKind::Spawn(b) => self.scan_raw_block(b, used),
            StmtKind::Return(None) | StmtKind::Break | StmtKind::Continue => {}
        }
    }

    fn scan_raw_expr(&mut self, expr: &Expr, used: &mut HashSet<String>) {
        match &expr.kind {
            ExprKind::Ident(name) => {
                used.insert(name.clone());
            }
            ExprKind::String(s) => {
                collect_interp_roots(s, used);
            }
            ExprKind::Binary { left, right, .. } => {
                self.scan_raw_expr(left, used);
                self.scan_raw_expr(right, used);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Try(inner)
            | ExprKind::Member { target: inner, .. }
            | ExprKind::OptionalMember { target: inner, .. } => {
                self.scan_raw_expr(inner, used);
            }
            ExprKind::List(es) | ExprKind::Tuple(es) => {
                for e in es {
                    self.scan_raw_expr(e, used);
                }
            }
            ExprKind::MapLit(entries) => {
                for (k, v) in entries {
                    self.scan_raw_expr(k, used);
                    self.scan_raw_expr(v, used);
                }
            }
            ExprKind::Index { target, index } => {
                self.scan_raw_expr(target, used);
                self.scan_raw_expr(index, used);
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
                named_args,
            } => {
                if let ExprKind::Member { field, .. } = &callee.kind
                    && matches!(field.as_str(), "query" | "query_one" | "exec")
                    && let Some(sql_arg) = args.first()
                    && let ExprKind::String(sql) = &sql_arg.kind
                {
                    let mut holes = HashSet::new();
                    collect_interp_roots(sql, &mut holes);
                    if !holes.is_empty() {
                        self.emit(
                            "sql-interpolation",
                            LintSeverity::Warning,
                            sql_arg.span,
                            "String interpolation in SQL query risks SQL injection",
                            Some("Use '?' placeholders and pass parameters as a list argument".to_string()),
                        );
                    }
                }
                self.scan_raw_expr(callee, used);
                for t in type_args {
                    collect_type_expr_roots(t, used);
                }
                for a in args {
                    self.scan_raw_expr(a, used);
                }
                for na in named_args {
                    self.scan_raw_expr(&na.value, used);
                }
            }
            ExprKind::Closure {
                params,
                return_type,
                body,
            } => {
                for p in params {
                    collect_type_expr_roots(&p.ty, used);
                    if let Some(d) = &p.default {
                        self.scan_raw_expr(d, used);
                    }
                }
                if let Some(rt) = return_type {
                    collect_type_expr_roots(rt, used);
                }
                self.scan_raw_block(body, used);
            }
            ExprKind::Spawn(body) => self.scan_raw_block(body, used),
            ExprKind::Await(inner) => self.scan_raw_expr(inner, used),
            ExprKind::IfExpr {
                condition,
                then_block,
                else_block,
                ..
            } => {
                self.scan_raw_expr(condition, used);
                self.scan_raw_block(then_block, used);
                self.scan_raw_block(else_block, used);
            }
            ExprKind::SwitchExpr { expr: scr, cases } => {
                self.scan_raw_expr(scr, used);
                for c in cases {
                    collect_pattern_roots(&c.pattern, used);
                    self.scan_raw_block(&c.body, used);
                }
            }
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Nil => {}
        }
    }
}

fn is_synthetic_name(name: &str) -> bool {
    name.starts_with("__")
}

fn is_user_ident(name: &str) -> bool {
    !name.starts_with('_')
}

fn type_contains_error(ty: &Type, checked: &CheckedProgram) -> bool {
    match ty {
        Type::Union(vars) => vars.iter().any(|v| is_error_type(v, checked)),
        other => is_error_type(other, checked),
    }
}

fn is_single_bool_lit(block: &Block, expected: bool) -> bool {
    matches!(
        block.stmts.as_slice(),
        [Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Bool(b),
                ..
            }),
            ..
        }] if *b == expected
    )
}

fn is_pure_comparable(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Ident(_)
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::String(_)
        | ExprKind::Bool(_)
        | ExprKind::Nil => true,
        ExprKind::Member { target, .. } | ExprKind::OptionalMember { target, .. } => {
            is_pure_comparable(target)
        }
        ExprKind::Unary { expr: inner, .. } => is_pure_comparable(inner),
        ExprKind::Index { target, index } => {
            is_pure_comparable(target) && is_pure_comparable(index)
        }
        _ => false,
    }
}

fn expr_structurally_eq(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Ident(x), ExprKind::Ident(y)) => x == y,
        (ExprKind::Int(x), ExprKind::Int(y)) => x == y,
        (ExprKind::Float(x), ExprKind::Float(y)) => x.to_bits() == y.to_bits(),
        (ExprKind::String(x), ExprKind::String(y)) => x == y,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Nil, ExprKind::Nil) => true,
        (
            ExprKind::Member {
                target: t1,
                field: f1,
            },
            ExprKind::Member {
                target: t2,
                field: f2,
            },
        )
        | (
            ExprKind::OptionalMember {
                target: t1,
                field: f1,
            },
            ExprKind::OptionalMember {
                target: t2,
                field: f2,
            },
        ) => f1 == f2 && expr_structurally_eq(t1, t2),
        (
            ExprKind::Unary {
                op: o1,
                expr: e1,
            },
            ExprKind::Unary {
                op: o2,
                expr: e2,
            },
        ) => o1 == o2 && expr_structurally_eq(e1, e2),
        (
            ExprKind::Index {
                target: t1,
                index: i1,
            },
            ExprKind::Index {
                target: t2,
                index: i2,
            },
        ) => expr_structurally_eq(t1, t2) && expr_structurally_eq(i1, i2),
        _ => false,
    }
}

fn is_interp_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn collect_interp_roots(s: &str, out: &mut HashSet<String>) {
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == ESCAPED_OPEN_BRACE || ch == ESCAPED_CLOSE_BRACE {
            continue;
        }
        if ch == '{' {
            let mut seg = String::new();
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == '}' {
                    closed = true;
                    break;
                }
                seg.push(inner);
            }
            if closed && !seg.is_empty() {
                let parts: Vec<&str> = seg.split('.').collect();
                if parts.iter().all(|p| is_interp_ident(p)) {
                    out.insert(parts[0].to_string());
                }
            }
        }
    }
}

fn collect_type_expr_roots(te: &TypeExpr, out: &mut HashSet<String>) {
    match te {
        TypeExpr::Named(n) => {
            if let Some(root) = n.split('.').next() {
                out.insert(root.to_string());
            }
        }
        TypeExpr::Generic { name, type_args } => {
            if let Some(root) = name.split('.').next() {
                out.insert(root.to_string());
            }
            for ta in type_args {
                collect_type_expr_roots(ta, out);
            }
        }
        TypeExpr::List(inner) | TypeExpr::Optional(inner) => collect_type_expr_roots(inner, out),
        TypeExpr::Union(vars) | TypeExpr::Tuple(vars) => {
            for v in vars {
                collect_type_expr_roots(v, out);
            }
        }
        TypeExpr::Func {
            params,
            return_type,
        } => {
            for p in params {
                collect_type_expr_roots(p, out);
            }
            collect_type_expr_roots(return_type, out);
        }
    }
}

fn collect_pattern_roots(pat: &Pattern, out: &mut HashSet<String>) {
    match &pat.kind {
        PatternKind::Ident(n) => {
            if let Some((root, _)) = n.split_once('.') {
                out.insert(root.to_string());
            }
        }
        PatternKind::Type { name, .. } => {
            let base = name.split('<').next().unwrap_or(name);
            if let Some(root) = base.split('.').next() {
                out.insert(root.to_string());
            }
        }
        PatternKind::EnumVariant { enum_name, .. } => {
            if let Some(root) = enum_name.split('.').next() {
                out.insert(root.to_string());
            }
        }
        PatternKind::Tuple(ps) | PatternKind::Or(ps) => {
            for p in ps {
                collect_pattern_roots(p, out);
            }
        }
        PatternKind::Wildcard
        | PatternKind::Nil
        | PatternKind::IntLit(_)
        | PatternKind::StringLit(_)
        | PatternKind::BoolLit(_)
        | PatternKind::IntRange { .. } => {}
    }
}

pub fn lint_checked(
    program: &Program,
    checked: &CheckedProgram,
    source: &str,
    file: Option<&Path>,
    config: &LintConfig,
) -> Vec<LintDiagnostic> {
    let mut linter = Linter {
        checked,
        file: file.map(|p| p.display().to_string()),
        config,
        suppressions: Suppressions::parse(source),
        in_defer: false,
        diags: Vec::new(),
    };
    linter.lint_checked_program(program);
    if let Ok(raw_prog) = frontend::parse_source(source) {
        linter.lint_raw_source(&raw_prog);
    }
    linter.diags.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.code.cmp(b.code))
    });
    linter.diags
}

pub fn lint_file(path: &Path, config: &LintConfig) -> Result<Vec<LintDiagnostic>, String> {
    let source = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
    let (program, checked) = frontend::check_file(path)?;
    Ok(lint_checked(&program, &checked, &source, Some(path), config))
}

fn collect_cdt_files(path: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("cdt") {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    if path.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == "node_modules" || name.starts_with('.') {
                continue;
            }
            collect_cdt_files(&p, out)?;
        }
        return Ok(());
    }
    Err(format!("Path not found: '{}'", path.display()))
}

pub fn lint_path(path: &Path, config: &LintConfig) -> Result<(usize, Vec<LintDiagnostic>), String> {
    let mut files = Vec::new();
    collect_cdt_files(path, &mut files)?;
    let mut all_diags = Vec::new();
    for file in &files {
        let mut diags = lint_file(file, config)
            .map_err(|e| crate::diagnostics::tag_file_error(file, e))?;
        all_diags.append(&mut diags);
    }
    Ok((files.len(), all_diags))
}

pub fn render_lint_diagnostics(diags: &[LintDiagnostic], use_color: bool) -> String {
    let (yellow_bold, cyan_bold, reset) = if use_color {
        ("\x1b[1;33m", "\x1b[1;36m", "\x1b[0m")
    } else {
        ("", "", "")
    };
    let mut source_cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut out = String::new();

    for (i, d) in diags.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let sev = d.severity.as_str();
        let _ = writeln!(
            out,
            "{}{}[{}][{}:{}]{}: {}",
            yellow_bold, sev, d.code, d.line, d.col, reset, d.message
        );
        if let Some(ref f) = d.file {
            let _ = writeln!(out, " {}-->{} {}:{}:{}", cyan_bold, reset, f, d.line, d.col);
            if d.line > 0 {
                let lines = source_cache.entry(f.clone()).or_insert_with(|| {
                    fs::read_to_string(f)
                        .unwrap_or_default()
                        .lines()
                        .map(|s| s.to_string())
                        .collect()
                });
                if let Some(src_line) = lines.get(d.line - 1) {
                    let num_str = d.line.to_string();
                    let gutter = " ".repeat(num_str.len());
                    let pad: String = src_line
                        .chars()
                        .take(d.col.saturating_sub(1))
                        .map(|c| if c == '\t' { '\t' } else { ' ' })
                        .collect();
                    let _ = writeln!(out, " {} {}|{}", gutter, cyan_bold, reset);
                    let _ = writeln!(out, " {}{} |{} {}", cyan_bold, num_str, reset, src_line);
                    let _ = writeln!(
                        out,
                        " {} {}|{} {}{}^{}",
                        gutter, cyan_bold, reset, pad, yellow_bold, reset
                    );
                }
            }
        }
        if let Some(ref help) = d.help {
            let _ = writeln!(out, " {}help{}: {}", cyan_bold, reset, help);
        }
    }

    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn render_lint_json(diags: &[LintDiagnostic]) -> String {
    let items: Vec<String> = diags
        .iter()
        .map(|d| {
            let file_json = match &d.file {
                Some(f) => format!("\"{}\"", escape_json(f)),
                None => "null".to_string(),
            };
            let help_json = match &d.help {
                Some(h) => format!("\"{}\"", escape_json(h)),
                None => "null".to_string(),
            };
            format!(
                r#"{{"file":{},"line":{},"col":{},"severity":"{}","code":"{}","message":"{}","help":{}}}"#,
                file_json,
                d.line,
                d.col,
                d.severity.as_str(),
                d.code,
                escape_json(&d.message),
                help_json
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lint_src(src: &str) -> Vec<LintDiagnostic> {
        lint_src_cfg(src, &LintConfig::default())
    }

    fn lint_src_cfg(src: &str, cfg: &LintConfig) -> Vec<LintDiagnostic> {
        let (prog, checked) = frontend::check_source(src).expect("source should check");
        lint_checked(&prog, &checked, src, Some(Path::new("sample.cdt")), cfg)
    }

    #[test]
    fn lint_unused_var_param_and_unnecessary_mut() {
        let src = r#"
func work(used: Int, unused_p: Int, _ok_unused: Int) -> Int {
    unused_v := 10
    _ignored := 20
    var not_mut = 5
    var typed_empty: Map<String, Int> = [:]
    var actually_mut = 1
    actually_mut += 2
    return used + not_mut + actually_mut + typed_empty.len()
}
"#;
        let diags = lint_src(src);
        let codes: Vec<(&str, &str)> = diags
            .iter()
            .map(|d| (d.code, d.message.as_str()))
            .collect();
        assert!(codes.iter().any(|(c, m)| *c == "unused-param" && m.contains("unused_p")), "{codes:?}");
        assert!(!codes.iter().any(|(_, m)| m.contains("_ok_unused")), "{codes:?}");
        assert!(codes.iter().any(|(c, m)| *c == "unused-var" && m.contains("unused_v")), "{codes:?}");
        assert!(!codes.iter().any(|(_, m)| m.contains("_ignored")), "{codes:?}");
        assert!(codes.iter().any(|(c, m)| *c == "unnecessary-mut" && m.contains("not_mut")), "{codes:?}");
        assert!(!codes.iter().any(|(c, m)| *c == "unnecessary-mut" && m.contains("typed_empty")), "{codes:?}");
        assert!(!codes.iter().any(|(c, m)| *c == "unnecessary-mut" && m.contains("actually_mut")), "{codes:?}");
    }

    #[test]
    fn lint_discarded_error_and_unreachable_code() {
        let src = r#"
error AppError { msg: String }

func fallible() -> Int | AppError {
    return 1
}

func run(flag: Bool) -> Int {
    fallible()
    if flag {
        return 10
        x := 20
        _u := x
    }
    return 0
}
"#;
        let diags = lint_src(src);
        assert!(diags.iter().any(|d| d.code == "discarded-error"), "{diags:?}");
        assert!(diags.iter().any(|d| d.code == "unreachable-code"), "{diags:?}");
    }

    #[test]
    fn lint_self_comparison_redundant_bool_compound_and_map() {
        let src = r#"
func demo(x: Int, cond: Bool) -> Int {
    var acc = 0
    acc = acc + 1
    acc += 2
    _b1 := x == x
    _b2 := cond == true
    _b3 := if cond { true } else { false }
    _m1 := Map.from([("a", 1)])
    _m2 := ["b": 2]
    if x > 100 {
    }
    return acc
}
"#;
        let diags = lint_src(src);
        let codes: Vec<&str> = diags.iter().map(|d| d.code).collect();
        assert_eq!(codes.iter().filter(|c| **c == "prefer-compound-assign").count(), 1, "{diags:?}");
        assert!(codes.contains(&"self-comparison"), "{diags:?}");
        assert_eq!(codes.iter().filter(|c| **c == "redundant-bool").count(), 2, "{diags:?}");
        assert_eq!(codes.iter().filter(|c| **c == "prefer-map-literal").count(), 1, "{diags:?}");
        assert!(codes.contains(&"empty-block"), "{diags:?}");
    }

    #[test]
    fn lint_sql_interpolation_and_unused_import() {
        let src = r#"
import * as db from "cdt.db"
import * as log from "cdt.log"
import * as metrics from "cdt.metrics"

struct Row { id: Int }

func bad_sql(conn: db.Connection, id: String) -> Int {
    log.info("query")
    _rows := conn.query<Row>("SELECT id FROM users WHERE id = {id}", [])
    _ok := conn.query<Row>("SELECT id FROM users WHERE id = ?", [db.text(id)])
    return 0
}
"#;
        let diags = lint_src(src);
        assert!(
            diags.iter().any(|d| d.code == "unused-import" && d.message.contains("metrics")),
            "{diags:?}"
        );
        assert!(
            !diags.iter().any(|d| d.code == "unused-import" && d.message.contains("log")),
            "{diags:?}"
        );
        assert!(
            !diags.iter().any(|d| d.code == "unused-import" && d.message.contains("db")),
            "{diags:?}"
        );
        assert_eq!(
            diags.iter().filter(|d| d.code == "sql-interpolation").count(),
            1,
            "{diags:?}"
        );
    }

    #[test]
    fn lint_suppression_ignore_and_render_outputs() {
        let src = r#"
func f(unused_p: Int) -> Int { // lint-ignore: unused-param
    // lint-ignore: unused-var
    dead := 1
    // lint-ignore: all
    var x = 2
    return 0
}
"#;
        let diags = lint_src(src);
        assert!(diags.is_empty(), "expected all suppressed, got: {diags:?}");

        let raw = r#"func f(a: Int) -> Int {
    dead := 1
    return a
}"#;
        let all = lint_src(raw);
        assert_eq!(all.len(), 1);
        let ignored = LintConfig::from_ignored_csv(["unused-var".to_string()]);
        assert!(lint_src_cfg(raw, &ignored).is_empty());

        let json = render_lint_json(&all);
        assert!(json.contains(r#""code":"unused-var""#));
        assert!(json.contains(r#""severity":"warning""#));

        let pretty = render_lint_diagnostics(&all, false);
        assert!(pretty.contains("warning[unused-var][2:5]: Unused variable 'dead'"));
    }
}
