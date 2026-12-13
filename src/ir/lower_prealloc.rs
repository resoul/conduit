use crate::frontend::ast::*;
use crate::frontend::types::{ModuleId, Type};
use crate::ir::lower::{CompactEnum, FnLowerer, LoopPrealloc, VarSlot};

impl<'a, 'b> FnLowerer<'a, 'b> {
    pub(crate) fn prealloc_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            self.prealloc_stmt(stmt);
        }
    }

    fn prealloc_initialized_local(&mut self, ty: &Type) -> VarSlot {
        let slot = self.prealloc_slot_for_ty(ty);
        if let Type::DataEnum(name) = ty
            && let Some(width) = self.mc.checked.data_enums[name].iter().try_fold(0, |width, variant| {
                let st = &self.mc.checked.structs[self.mc.checked.struct_by_name[&variant.struct_name]];
                (st.obj_len == 0 && st.scalar_len <= 2).then_some(width.max(st.scalar_len))
            })
        {
            let tag_s = self.alloc_local_s();
            for _ in 0..width {
                self.alloc_local_s();
            }
            self.compact_enums.insert(slot.reg, CompactEnum { tag_s, width: width as u8 });
        }
        slot
    }

    fn prealloc_stmt(&mut self, stmt: &Stmt) {
        let key = stmt as *const Stmt as usize;
        match &stmt.kind {
            StmtKind::Define { value, .. } => {
                self.collect_loop_consts_expr(value);
                let slot = self.prealloc_initialized_local(&value.ty);
                self.stmt_slots.insert(key, slot);
            }
            StmtKind::VarDecl { ty, init, .. } => {
                if let Some(e) = init {
                    self.collect_loop_consts_expr(e);
                }
                let var_ty = if let Some(te) = ty {
                    self.resolve_type(te).unwrap_or(Type::Any)
                } else if let Some(e) = init {
                    e.ty.clone()
                } else {
                    Type::Any
                };
                let slot = if init.is_some() {
                    self.prealloc_initialized_local(&var_ty)
                } else {
                    self.prealloc_slot_for_ty(&var_ty)
                };
                self.stmt_slots.insert(key, slot);
            }
            StmtKind::DestructureDefine { pattern, value } => {
                self.collect_loop_consts_expr(value);
                self.prealloc_pattern(pattern, &value.ty);
            }
            StmtKind::Assign { target, op: _, value } => {
                self.collect_loop_consts_expr(target);
                self.collect_loop_consts_expr(value);
            }
            StmtKind::Return(Some(e)) | StmtKind::Expr(e) => self.collect_loop_consts_expr(e),
            StmtKind::Return(None) | StmtKind::Break | StmtKind::Continue => {}
            StmtKind::If { condition, then_block, else_block } => {
                self.collect_loop_consts_expr(condition);
                self.prealloc_block(then_block);
                if let Some(eb) = else_block {
                    self.prealloc_block(eb);
                }
            }
            StmtKind::Guard { condition, else_block } => {
                self.collect_loop_consts_expr(condition);
                self.prealloc_block(else_block);
            }
            StmtKind::GuardLet { value, else_block, .. } => {
                self.collect_loop_consts_expr(value);
                let inner_ty =
                    crate::frontend::check::unwrap_optional_inner(&value.ty).unwrap_or(Type::Any);
                let slot = self.prealloc_slot_for_ty(&inner_ty);
                self.stmt_slots.insert(key, slot);
                self.prealloc_block(else_block);
            }
            StmtKind::IfLet { value, then_block, else_block, .. } => {
                self.collect_loop_consts_expr(value);
                let inner_ty =
                    crate::frontend::check::unwrap_optional_inner(&value.ty).unwrap_or(Type::Any);
                let slot = self.prealloc_slot_for_ty(&inner_ty);
                self.stmt_slots.insert(key, slot);
                self.prealloc_block(then_block);
                if let Some(eb) = else_block {
                    self.prealloc_block(eb);
                }
            }
            StmtKind::ForIn { pattern, iterable, body } => {
                self.collect_loop_consts_expr(iterable);
                let elem_ty = match &iterable.ty {
                    Type::List(inner) => (**inner).clone(),
                    Type::Map(k, v) => Type::Tuple(vec![(**k).clone(), (**v).clone()]),
                    Type::Generic { type_id, type_args }
                        if type_id.module == ModuleId::Native("cdt.chan".to_string())
                            && type_id.name == "Chan" =>
                    {
                        type_args.first().cloned().unwrap_or(Type::Any)
                    }
                    _ => Type::Int,
                };
                let idx_s = self.alloc_local_s();
                let aux_s = self.alloc_local_s();
                let list_o = self.alloc_local_o();
                let elem_reg = if elem_ty.is_scalar() {
                    self.alloc_local_s()
                } else {
                    self.alloc_local_o()
                };
                self.loop_slots.insert(key, LoopPrealloc { idx_s, aux_s, elem_reg, list_o });
                self.prealloc_pattern(pattern, &elem_ty);
                self.loop_depth += 1;
                self.prealloc_block(body);
                self.loop_depth -= 1;
            }
            StmtKind::While { condition, body } => {
                self.collect_loop_consts_expr(condition);
                let idx_s = self.alloc_local_s();
                let aux_s = self.alloc_local_s();
                self.loop_slots.insert(key, LoopPrealloc { idx_s, aux_s, elem_reg: 0, list_o: 0 });
                self.loop_depth += 1;
                self.prealloc_block(body);
                self.loop_depth -= 1;
            }
            StmtKind::Switch { expr, cases } => {
                self.collect_loop_consts_expr(expr);
                for case in cases {
                    self.prealloc_pattern(&case.pattern, &expr.ty);
                    self.prealloc_block(&case.body);
                }
            }
            StmtKind::Defer(block) => {
                self.has_defer = true;
                let owned = std::sync::Arc::new(block.clone());
                self.prealloc_block(&owned);
                self.defer_blocks.insert(key, owned);
            }
            StmtKind::Spawn(_) => {}
        }
    }

    fn prealloc_pattern(&mut self, pat: &Pattern, ty: &Type) {
        let pkey = pat as *const Pattern as usize;
        match (&pat.kind, ty) {
            (PatternKind::Wildcard | PatternKind::Nil, _) => {}
            (PatternKind::Ident(name), Type::Enum(_) | Type::DataEnum(_))
                if name.contains('.') => {}
            (PatternKind::Ident(name), _) => {
                let slot = self.prealloc_slot_for_ty(ty);
                self.pat_slots.insert((pkey, name.clone()), slot);
            }
            (PatternKind::Tuple(pats), Type::Tuple(tys)) if pats.len() == tys.len() => {
                for (p, t) in pats.iter().zip(tys.iter()) {
                    self.prealloc_pattern(p, t);
                }
            }
            (PatternKind::Tuple(pats), _) => {
                for p in pats {
                    self.prealloc_pattern(p, &Type::Any);
                }
            }
            (PatternKind::Type { name, binding }, Type::DataEnum(ename)) => {
                if let Some((_, vname)) = name.rsplit_once('.')
                    && let Ok((_, resolved)) = crate::frontend::check::resolve_data_enum_bindings(
                        self.mc.checked,
                        ename,
                        vname,
                        &[(None, binding.clone())],
                    )
                {
                    for (local, field) in resolved {
                        let slot = self.prealloc_slot_for_ty(&field.ty);
                        self.pat_slots.insert((pkey, local), slot);
                    }
                }
            }
            (PatternKind::Type { name, binding }, _) => {
                if binding != "_" {
                    let resolved = crate::frontend::monomorph::resolve_switch_pattern_type(
                        name,
                        ty,
                        self.mc.checked,
                    )
                    .unwrap_or(Type::Any);
                    let slot = self.prealloc_slot_for_ty(&resolved);
                    self.pat_slots.insert((pkey, binding.clone()), slot);
                }
            }
            (
                PatternKind::EnumVariant {
                    enum_name,
                    variant_name,
                    bindings,
                },
                _,
            ) => {
                if let Some(elem_ty) = crate::frontend::check_native::select_result_elem(ty)
                    && let Ok((_, resolved)) =
                        crate::frontend::check_native::resolve_select_result_bindings(
                            elem_ty,
                            variant_name,
                            bindings,
                        )
                {
                    for (local, fty, _, _, _) in resolved {
                        let slot = self.prealloc_slot_for_ty(&fty);
                        self.pat_slots.insert((pkey, local), slot);
                    }
                } else if let Ok((_, resolved)) = crate::frontend::check::resolve_data_enum_bindings(
                    self.mc.checked,
                    enum_name,
                    variant_name,
                    bindings,
                ) {
                    for (local, field) in resolved {
                        let slot = self.prealloc_slot_for_ty(&field.ty);
                        self.pat_slots.insert((pkey, local), slot);
                    }
                }
            }
            (PatternKind::Or(pats), _) => {
                for p in pats {
                    self.prealloc_pattern(p, ty);
                }
            }
            (
                PatternKind::IntLit(_)
                | PatternKind::StringLit(_)
                | PatternKind::BoolLit(_)
                | PatternKind::IntRange { .. },
                _,
            ) => {}
        }
    }

    fn collect_loop_consts_expr(&mut self, expr: &Expr) {
        let ekey = expr as *const Expr as usize;
        match &expr.kind {
            ExprKind::Int(n) => {
                if self.loop_depth > 0 && i16::try_from(*n).is_err() && !self.hoisted_ints.contains_key(n) {
                    let reg = self.alloc_local_s();
                    self.hoisted_ints.insert(*n, reg);
                    self.pending_hoist_ints.push(*n);
                }
            }
            ExprKind::Float(v) => {
                let bits = v.to_bits();
                if self.loop_depth > 0 && !self.hoisted_floats.contains_key(&bits) {
                    let reg = self.alloc_local_s();
                    self.hoisted_floats.insert(bits, reg);
                    self.pending_hoist_floats.push(bits);
                }
            }
            ExprKind::Unary { op: UnaryOp::Neg, expr: inner } => {
                if let ExprKind::Int(n) = inner.kind {
                    let neg = n.wrapping_neg();
                    if self.loop_depth > 0 && i16::try_from(neg).is_err() && !self.hoisted_ints.contains_key(&neg) {
                        let reg = self.alloc_local_s();
                        self.hoisted_ints.insert(neg, reg);
                        self.pending_hoist_ints.push(neg);
                    }
                } else if let ExprKind::Float(v) = inner.kind {
                    let bits = (-v).to_bits();
                    if self.loop_depth > 0 && !self.hoisted_floats.contains_key(&bits) {
                        let reg = self.alloc_local_s();
                        self.hoisted_floats.insert(bits, reg);
                        self.pending_hoist_floats.push(bits);
                    }
                } else {
                    self.collect_loop_consts_expr(inner);
                }
            }
            ExprKind::String(s) => {
                if self.loop_depth > 0 && !self.hoisted_strs.contains_key(s) {
                    let reg = self.alloc_local_o();
                    self.hoisted_strs.insert(s.clone(), reg);
                    self.pending_hoist_strs.push(s.clone());
                }
            }
            ExprKind::Binary { left, right, .. } => {
                self.collect_loop_consts_expr(left);
                self.collect_loop_consts_expr(right);
            }
            ExprKind::Unary { expr: inner, .. } | ExprKind::Try(inner) => {
                self.collect_loop_consts_expr(inner);
            }
            ExprKind::List(elems) | ExprKind::Tuple(elems) => {
                for e in elems {
                    self.collect_loop_consts_expr(e);
                }
            }
            ExprKind::MapLit(entries) => {
                for (k, v) in entries {
                    self.collect_loop_consts_expr(k);
                    self.collect_loop_consts_expr(v);
                }
            }
            ExprKind::Call { callee, args, named_args, .. } => {
                self.collect_loop_consts_expr(callee);
                for a in args {
                    self.collect_loop_consts_expr(a);
                }
                for na in named_args {
                    self.collect_loop_consts_expr(&na.value);
                }
            }
            ExprKind::Member { target, .. } | ExprKind::OptionalMember { target, .. } => {
                self.collect_loop_consts_expr(target);
            }
            ExprKind::Index { target, index } => {
                self.collect_loop_consts_expr(target);
                self.collect_loop_consts_expr(index);
            }
            ExprKind::IfExpr { binding, condition, then_block, else_block } => {
                self.collect_loop_consts_expr(condition);
                if binding.is_some() {
                    let inner_ty = crate::frontend::check::unwrap_optional_inner(&condition.ty)
                        .unwrap_or(Type::Any);
                    let slot = self.prealloc_slot_for_ty(&inner_ty);
                    self.expr_slots.insert(ekey, slot);
                }
                self.prealloc_block(then_block);
                self.prealloc_block(else_block);
            }
            ExprKind::SwitchExpr { expr: scr, cases } => {
                self.collect_loop_consts_expr(scr);
                for case in cases {
                    self.prealloc_pattern(&case.pattern, &scr.ty);
                    self.prealloc_block(&case.body);
                }
            }
            ExprKind::Await(inner) => self.collect_loop_consts_expr(inner),
            ExprKind::Bool(_)
            | ExprKind::Nil
            | ExprKind::Ident(_)
            | ExprKind::Closure { .. }
            | ExprKind::Spawn(_) => {}
        }
    }
}
