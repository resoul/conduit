use crate::ir::{CallableRef, Module};
use crate::vm::opcode::Op;

use super::lower::jump_target;

#[derive(Clone, Eq, PartialEq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(bits: usize) -> Self {
        Self {
            words: vec![0; bits.div_ceil(64)],
        }
    }

    #[inline]
    fn contains(&self, bit: u16) -> bool {
        let idx = bit as usize;
        let word = idx >> 6;
        word < self.words.len() && (self.words[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn insert(&mut self, bit: u16) {
        let idx = bit as usize;
        let word = idx >> 6;
        if word < self.words.len() {
            self.words[word] |= 1u64 << (idx & 63);
        }
    }

    #[inline]
    fn remove(&mut self, bit: u16) {
        let idx = bit as usize;
        let word = idx >> 6;
        if word < self.words.len() {
            self.words[word] &= !(1u64 << (idx & 63));
        }
    }

    fn set_all_from(&mut self, start: u16, total: u16) {
        for r in start..total {
            self.insert(r);
        }
    }

    fn clear_all(&mut self) {
        self.words.fill(0);
    }

    fn union_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            let prev = *dst;
            *dst |= src;
            if *dst != prev {
                changed = true;
            }
        }
        changed
    }

    fn assign_and_not_union(&mut self, uses: &Self, out: &Self, defs: &Self) -> bool {
        let mut changed = false;
        for i in 0..self.words.len() {
            let next = uses.words[i] | (out.words[i] & !defs.words[i]);
            if self.words[i] != next {
                self.words[i] = next;
                changed = true;
            }
        }
        changed
    }
}

struct Block {
    start: usize,
    end: usize,
    succs: Vec<usize>,
    use_s: BitSet,
    def_s: BitSet,
    use_o: BitSet,
    def_o: BitSet,
    live_in_s: BitSet,
    live_out_s: BitSet,
    live_in_o: BitSet,
    live_out_o: BitSet,
}

#[derive(Default)]
struct OpEffects {
    reads_s: Vec<u16>,
    reads_s_from: Option<u16>,
    writes_s: Vec<u16>,
    reads_o: Vec<u16>,
    reads_o_from: Option<u16>,
    writes_o: Vec<u16>,
}

impl OpEffects {
    fn clear(&mut self) {
        self.reads_s.clear();
        self.reads_s_from = None;
        self.writes_s.clear();
        self.reads_o.clear();
        self.reads_o_from = None;
        self.writes_o.clear();
    }
}

fn switch_table_len(op: Op) -> usize {
    match op {
        Op::SwitchIntImm { count, .. } => count as usize + 1,
        Op::SwitchScalarTag { tag_count, .. } | Op::SwitchTag { tag_count, .. } => {
            tag_count as usize + 1
        }
        _ => 0,
    }
}

fn ends_block(op: Op) -> bool {
    jump_target(op).is_some()
        || switch_table_len(op) > 0
        || matches!(
            op,
            Op::ReturnScalar { .. }
                | Op::ReturnAddInt { .. }
                | Op::ReturnObj { .. }
                | Op::ReturnVoid
                | Op::ReturnScalarIfLtIntImm { .. }
                | Op::TryUnwrapScalar { ret_on_err: true, .. }
                | Op::TryCheckObj { ret_on_err: true, .. }
        )
}

fn is_unconditional_stop(op: Op) -> bool {
    switch_table_len(op) > 0
        || matches!(
            op,
            Op::Jump { .. }
                | Op::ReturnScalar { .. }
                | Op::ReturnAddInt { .. }
                | Op::ReturnObj { .. }
                | Op::ReturnVoid
        )
}

fn collect_op_effects(
    op: Op,
    num_scalars: u16,
    num_objs: u16,
    module: &Module,
    eff: &mut OpEffects,
) {
    eff.clear();
    match op {
        Op::LoadImmInt { dst, .. }
        | Op::LoadConstInt { dst, .. }
        | Op::LoadConstFloat { dst, .. }
        | Op::LoadBool { dst, .. } => eff.writes_s.push(dst),

        Op::MoveScalar { dst, src }
        | Op::AddIntImm { dst, a: src, .. }
        | Op::MulAddIntImm { dst, src, .. }
        | Op::MulIntImm { dst, a: src, .. }
        | Op::ModIntConst { dst, a: src, .. }
        | Op::ModIntImm { dst, a: src, .. }
        | Op::NegInt { dst, src }
        | Op::IntToFloat { dst, src }
        | Op::FloatFloor { dst, src }
        | Op::FloatRound { dst, src }
        | Op::EqIntImm { dst, a: src, .. }
        | Op::LtIntImm { dst, a: src, .. }
        | Op::NotBool { dst, src } => {
            eff.reads_s.push(src);
            eff.writes_s.push(dst);
        }

        Op::AddInt { dst, a, b }
        | Op::SubInt { dst, a, b }
        | Op::MulInt { dst, a, b }
        | Op::DivInt { dst, a, b }
        | Op::ModInt { dst, a, b }
        | Op::BitAndInt { dst, a, b }
        | Op::BitOrInt { dst, a, b }
        | Op::BitXorInt { dst, a, b }
        | Op::ShiftLeftInt { dst, a, b }
        | Op::ShiftRightInt { dst, a, b }
        | Op::AddFloat { dst, a, b }
        | Op::SubFloat { dst, a, b }
        | Op::MulFloat { dst, a, b }
        | Op::DivFloat { dst, a, b }
        | Op::EqInt { dst, a, b }
        | Op::NeInt { dst, a, b }
        | Op::LtInt { dst, a, b }
        | Op::LeInt { dst, a, b }
        | Op::GtInt { dst, a, b }
        | Op::GeInt { dst, a, b }
        | Op::EqFloat { dst, a, b }
        | Op::LtFloat { dst, a, b }
        | Op::LeFloat { dst, a, b } => {
            eff.reads_s.push(a);
            eff.reads_s.push(b);
            eff.writes_s.push(dst);
        }

        Op::MulAddInt { dst, a, b, c }
        | Op::FmaFloat { dst, a, b, c }
        | Op::ClampScalar { dst_s: dst, val_s: a, lo_s: b, hi_s: c, .. } => {
            eff.reads_s.push(a);
            eff.reads_s.push(b);
            eff.reads_s.push(c);
            eff.writes_s.push(dst);
        }

        Op::EqObj { dst_s, a_obj, b_obj } => {
            eff.reads_o.push(a_obj);
            eff.reads_o.push(b_obj);
            eff.writes_s.push(dst_s);
        }

        Op::Jump { .. } | Op::ReturnVoid => {}

        Op::JumpIfFalse { cond, .. }
        | Op::JumpIfTrue { cond, .. }
        | Op::JumpIfEqIntImm { a: cond, .. }
        | Op::JumpIfLtIntImm { a: cond, .. }
        | Op::SwitchIntImm { src: cond, .. }
        | Op::ReturnScalar { src: cond } => eff.reads_s.push(cond),

        Op::JumpIfLtInt { a, b, .. }
        | Op::ReturnScalarIfLtIntImm { a, src: b, .. }
        | Op::ReturnAddInt { a, b }
        | Op::ForRangeStep { idx_reg: a, limit_reg: b, .. } => {
            eff.reads_s.push(a);
            eff.reads_s.push(b);
        }

        Op::SwitchTag { src_obj, .. } | Op::ReturnObj { src: src_obj } => {
            eff.reads_o.push(src_obj);
        }

        Op::SwitchScalarTag { tag_s, src_obj, .. } => {
            eff.reads_s.push(tag_s);
            eff.reads_o.push(src_obj);
        }

        Op::MakeScalarEnum { dst_s, a, b, len, .. } => {
            if len >= 1 {
                eff.reads_s.push(a);
            }
            if len >= 2 {
                eff.reads_s.push(b);
            }
            eff.writes_s.push(dst_s);
            if len >= 1 {
                eff.writes_s.push(dst_s + 1);
            }
            if len >= 2 {
                eff.writes_s.push(dst_s + 2);
            }
        }

        Op::BoxScalarEnum { dst_obj, src_obj, tag_s, width } => {
            eff.reads_s.push(tag_s);
            for offset in 1..=u16::from(width) {
                if tag_s + offset < num_scalars {
                    eff.reads_s.push(tag_s + offset);
                }
            }
            eff.reads_o.push(src_obj);
            eff.writes_o.push(dst_obj);
        }

        Op::ReadScalarEnumField { dst_s, tag_s, src_obj, field_idx } => {
            eff.reads_s.push(tag_s);
            eff.reads_s.push(tag_s + 1 + u16::from(field_idx));
            eff.reads_o.push(src_obj);
            eff.writes_s.push(dst_s);
        }

        Op::ReadScalarEnumPair { dst_a, dst_b, tag_s, src_obj, field_a, field_b } => {
            eff.reads_s.push(tag_s);
            eff.reads_s.push(tag_s + 1 + u16::from(field_a));
            eff.reads_s.push(tag_s + 1 + u16::from(field_b));
            eff.reads_o.push(src_obj);
            eff.writes_s.push(dst_a);
            eff.writes_s.push(dst_b);
        }

        Op::AppendIntRangeTail { list_obj, idx_s, limit_s } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(idx_s);
            eff.reads_s.push(limit_s);
        }

        Op::CallSelfIntImm { arg_s, arg_o, src, .. } => {
            eff.reads_s.push(src);
            eff.reads_s_from = Some(arg_s);
            eff.reads_o_from = Some(arg_o);
        }

        Op::CallDirect { func_id, arg_base_s, arg_base_o, ret_reg } => {
            eff.reads_s_from = Some(arg_base_s);
            eff.reads_o_from = Some(arg_base_o);
            if let Some(callee) = module.functions.get(func_id as usize) {
                if callee.returns_obj {
                    eff.writes_o.push(ret_reg);
                } else {
                    eff.writes_s.push(ret_reg);
                }
            }
        }

        Op::CallCallable { callee_obj, arg_base_s, arg_base_o, .. } => {
            eff.reads_o.push(callee_obj);
            eff.reads_s_from = Some(arg_base_s);
            eff.reads_o_from = Some(arg_base_o);
        }

        Op::MakeClosure { dst_obj, proto_idx } => {
            if let Some(proto) = module.closures.get(proto_idx as usize) {
                eff.reads_s.extend_from_slice(&proto.capture_scalars);
                eff.reads_o.extend_from_slice(&proto.capture_objs);
            } else {
                eff.reads_s_from = Some(0);
                eff.reads_o_from = Some(0);
            }
            eff.writes_o.push(dst_obj);
        }

        Op::LoadUpvalueScalar { dst, .. } => eff.writes_s.push(dst),
        Op::LoadUpvalueObj { dst, .. }
        | Op::LoadFuncObj { dst_obj: dst, .. }
        | Op::LoadConstObj { dst_obj: dst, .. }
        | Op::NewListInt { dst_obj: dst, .. }
        | Op::NewListFloat { dst_obj: dst, .. }
        | Op::NewListObj { dst_obj: dst, .. }
        | Op::NewMap { dst_obj: dst } => eff.writes_o.push(dst),

        Op::ToBytes { dst_obj, src_obj }
        | Op::BytesToList { dst_obj, src_obj }
        | Op::MoveObj { dst_obj, src: src_obj }
        | Op::TakeObj { dst_obj, src: src_obj }
        | Op::ObjToStr { dst_obj, src_obj }
        | Op::StrMethod { dst_obj, src_obj, .. }
        | Op::ListReverse { dst_obj, list_obj: src_obj }
        | Op::ListEnumerate { dst_obj, list_obj: src_obj, .. }
        | Op::TupleGetObj { dst_obj, tuple_obj: src_obj, .. }
        | Op::GetFieldObj { dst_obj, rec_obj: src_obj, .. }
        | Op::JsonDecode { dst_obj, src_obj, .. }
        | Op::JsonEncode { dst_obj, src_obj }
        | Op::ValidationCheck { dst_obj, src_obj } => {
            eff.reads_o.push(src_obj);
            eff.writes_o.push(dst_obj);
        }

        Op::NewHttpRequest { dst_obj, desc_idx }
        | Op::NewRecord { dst_obj, desc_idx }
        | Op::NewRecordMove { dst_obj, desc_idx } => {
            if let Some(desc) = module.records.get(desc_idx as usize) {
                eff.reads_s.extend_from_slice(&desc.scalar_regs);
                eff.reads_o.extend_from_slice(&desc.obj_regs);
            } else {
                eff.reads_s_from = Some(0);
                eff.reads_o_from = Some(0);
            }
            eff.writes_o.push(dst_obj);
        }

        Op::MakeRangeList { dst_obj, start_s, end_s } => {
            eff.reads_s.push(start_s);
            eff.reads_s.push(end_s);
            eff.writes_o.push(dst_obj);
        }

        Op::ListAppendInt { list_obj, val_s } | Op::ListAppendFloat { list_obj, val_s } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(val_s);
        }

        Op::ListAppendObj { list_obj, val_obj }
        | Op::ListAppendObjMove { list_obj, val_obj } => {
            eff.reads_o.push(list_obj);
            eff.reads_o.push(val_obj);
        }

        Op::ListLen { dst_s, list_obj: src }
        | Op::StrLen { dst_s, str_obj: src }
        | Op::MapLen { dst_s, map_obj: src }
        | Op::TupleGetScalar { dst_s, tuple_obj: src, .. }
        | Op::GetFieldScalar { dst_s, rec_obj: src, .. }
        | Op::GetFieldStrLen { dst_s, rec_obj: src, .. }
        | Op::GetFieldListLen { dst_s, rec_obj: src, .. }
        | Op::UnboxScalar { dst_s, src_obj: src }
        | Op::IsTypeObj { dst_s, src_obj: src, .. } => {
            eff.reads_o.push(src);
            eff.writes_s.push(dst_s);
        }

        Op::AddIntFieldScalar { dst_s, a_s, rec_obj, .. } => {
            eff.reads_s.push(a_s);
            eff.reads_o.push(rec_obj);
            eff.writes_s.push(dst_s);
        }

        Op::StrConcat { dst_obj, a_obj, b_obj }
        | Op::ListJoin { dst_obj, list_obj: a_obj, sep_obj: b_obj } => {
            eff.reads_o.push(a_obj);
            eff.reads_o.push(b_obj);
            eff.writes_o.push(dst_obj);
        }

        Op::StrConcatInt { dst_obj, prefix_obj, src_s } => {
            eff.reads_o.push(prefix_obj);
            eff.reads_s.push(src_s);
            eff.writes_o.push(dst_obj);
        }

        Op::ScalarToStr { dst_obj, src_s, .. } | Op::BoxScalar { dst_obj, src_s, .. } => {
            eff.reads_s.push(src_s);
            eff.writes_o.push(dst_obj);
        }

        Op::StrReplace { dst_obj, str_obj, from_obj, to_obj } => {
            eff.reads_o.push(str_obj);
            eff.reads_o.push(from_obj);
            eff.reads_o.push(to_obj);
            eff.writes_o.push(dst_obj);
        }

        Op::ListIndex { dst_obj, list_obj, idx_s, .. }
        | Op::ListGet { dst_obj, list_obj, idx_s, .. } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(idx_s);
            eff.writes_o.push(dst_obj);
        }

        Op::ListContainsScalar { dst_s, list_obj, val_s, .. } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(val_s);
            eff.writes_s.push(dst_s);
        }

        Op::ListContainsObj { dst_s, list_obj, val_obj } => {
            eff.reads_o.push(list_obj);
            eff.reads_o.push(val_obj);
            eff.writes_s.push(dst_s);
        }

        Op::ListSlice { dst_obj, list_obj, start_s, end_s } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(start_s);
            eff.reads_s.push(end_s);
            eff.writes_o.push(dst_obj);
        }

        Op::ForListInt { list_obj, idx_s, elem_s, .. }
        | Op::ForListIntStep { list_obj, idx_s, elem_s, .. } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(idx_s);
            eff.reads_s.push(elem_s);
        }

        Op::SumListIntTail { list_obj, idx_s, elem_s, acc_s } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(idx_s);
            eff.reads_s.push(elem_s);
            eff.reads_s.push(acc_s);
        }

        Op::ForListObj { list_obj, idx_s, elem_obj, .. } => {
            eff.reads_o.push(list_obj);
            eff.reads_s.push(idx_s);
            eff.reads_o.push(elem_obj);
        }

        Op::MapSetIntInt { map_obj, key_s, val_s } => {
            eff.reads_o.push(map_obj);
            eff.reads_s.push(key_s);
            eff.reads_s.push(val_s);
        }

        Op::MapGetIntIntOrImm { dst_s, map_obj, key_s, .. } => {
            eff.reads_o.push(map_obj);
            eff.reads_s.push(key_s);
            eff.writes_s.push(dst_s);
        }

        Op::AddIntMapGetOrImm { dst_s, a, map_obj, key_s, .. } => {
            eff.reads_s.push(a);
            eff.reads_o.push(map_obj);
            eff.reads_s.push(key_s);
            eff.writes_s.push(dst_s);
        }

        Op::MapGetIntIntOr { dst_s, map_obj, key_s, def_s } => {
            eff.reads_o.push(map_obj);
            eff.reads_s.push(key_s);
            eff.reads_s.push(def_s);
            eff.writes_s.push(dst_s);
        }

        Op::SumIntMapRangeTail { acc_s, map_obj, idx_s, limit_s, .. } => {
            eff.reads_s.push(acc_s);
            eff.reads_o.push(map_obj);
            eff.reads_s.push(idx_s);
            eff.reads_s.push(limit_s);
        }

        Op::RunPipeline { dst_obj, src_obj, plan_idx } => {
            eff.reads_o.push(src_obj);
            if let Some(plan) = module.pipelines.get(plan_idx as usize) {
                for stage in plan.stages.iter() {
                    let callable = match *stage {
                        crate::ir::PipelineStage::MapScalarToScalar(c)
                        | crate::ir::PipelineStage::FilterScalar(c)
                        | crate::ir::PipelineStage::MapObjToObj(c)
                        | crate::ir::PipelineStage::FilterObj(c)
                        | crate::ir::PipelineStage::ReduceScalar(c)
                        | crate::ir::PipelineStage::MapObjToScalar(c)
                        | crate::ir::PipelineStage::MapScalarToObj(c) => c,
                    };
                    if let CallableRef::RegObj(r) = callable {
                        eff.reads_o.push(r);
                    }
                }
            } else {
                eff.reads_o_from = Some(0);
            }
            eff.writes_o.push(dst_obj);
        }

        Op::TryUnwrapScalar { dst_s, src_obj, .. } => {
            eff.reads_o.push(src_obj);
            eff.writes_s.push(dst_s);
        }

        Op::TryCheckObj { src_obj, .. } => eff.reads_o.push(src_obj),

        Op::TimeOp { dst_obj, arg_reg, .. } => {
            if arg_reg < num_scalars {
                eff.reads_s.push(arg_reg);
            }
            if arg_reg < num_objs {
                eff.reads_o.push(arg_reg);
            }
            eff.writes_o.push(dst_obj);
        }

        Op::ValidationOp { dst_obj, a_reg, b_reg, .. } => {
            for r in [a_reg, b_reg] {
                if r < num_scalars {
                    eff.reads_s.push(r);
                }
                if r < num_objs {
                    eff.reads_o.push(r);
                }
            }
            eff.writes_o.push(dst_obj);
        }

        Op::ExtOp { a, b, c, .. } => {
            // Conservatively treat a, b, c as potentially read in either register bank.
            for r in [a, b, c] {
                if r < num_scalars {
                    eff.reads_s.push(r);
                }
                if r < num_objs {
                    eff.reads_o.push(r);
                }
            }
        }
    }
}

fn step_liveness_backward(
    op: Op,
    num_scalars: u16,
    num_objs: u16,
    module: &Module,
    eff: &mut OpEffects,
    live_s: &mut BitSet,
    live_o: &mut BitSet,
) {
    collect_op_effects(op, num_scalars, num_objs, module, eff);
    for &w in &eff.writes_s {
        live_s.remove(w);
    }
    for &w in &eff.writes_o {
        live_o.remove(w);
    }
    for &r in &eff.reads_s {
        live_s.insert(r);
    }
    if let Some(from) = eff.reads_s_from {
        live_s.set_all_from(from, num_scalars);
    }
    for &r in &eff.reads_o {
        live_o.insert(r);
    }
    if let Some(from) = eff.reads_o_from {
        live_o.set_all_from(from, num_objs);
    }
}

fn all_distinct_nonempty(regs: &[u16]) -> bool {
    if regs.is_empty() {
        return false;
    }
    for (i, &r) in regs.iter().enumerate() {
        if regs[i + 1..].contains(&r) {
            return false;
        }
    }
    true
}

fn remap_branch_target(op: &mut Op, old_to_new: &[u32]) {
    let target = match op {
        Op::Jump { target }
        | Op::JumpIfFalse { target, .. }
        | Op::JumpIfTrue { target, .. }
        | Op::JumpIfLtInt { target, .. }
        | Op::JumpIfLtIntImm { target, .. }
        | Op::JumpIfEqIntImm { target, .. }
        | Op::ForRangeStep { target, .. }
        | Op::ForListInt { exit_target: target, .. }
        | Op::ForListIntStep { target, .. }
        | Op::ForListObj { exit_target: target, .. } => target,
        _ => return,
    };
    *target = old_to_new[*target as usize];
}

pub(crate) fn optimize_function_ops(
    ops: &mut Vec<Op>,
    num_scalars: u16,
    num_objs: u16,
    module: &Module,
) {
    let n = ops.len();
    if n == 0 {
        return;
    }

    let mut is_switch_entry = vec![false; n];
    let mut is_block_start = vec![false; n];
    is_block_start[0] = true;

    for (pc, &op) in ops.iter().enumerate() {
        let tbl = switch_table_len(op);
        for offset in 1..=tbl {
            if pc + offset < n {
                is_switch_entry[pc + offset] = true;
                is_block_start[pc + offset] = true;
            }
        }
        if let Some(target) = jump_target(op)
            && (target as usize) < n
        {
            is_block_start[target as usize] = true;
        }
        if ends_block(op) && pc + 1 < n {
            is_block_start[pc + 1] = true;
        }
    }

    let mut block_of_pc = vec![0usize; n];
    let mut blocks = Vec::new();
    let mut cur_start = 0usize;
    for pc in 0..n {
        if pc > 0 && is_block_start[pc] {
            blocks.push(Block {
                start: cur_start,
                end: pc,
                succs: Vec::new(),
                use_s: BitSet::new(usize::from(num_scalars)),
                def_s: BitSet::new(usize::from(num_scalars)),
                use_o: BitSet::new(usize::from(num_objs)),
                def_o: BitSet::new(usize::from(num_objs)),
                live_in_s: BitSet::new(usize::from(num_scalars)),
                live_out_s: BitSet::new(usize::from(num_scalars)),
                live_in_o: BitSet::new(usize::from(num_objs)),
                live_out_o: BitSet::new(usize::from(num_objs)),
            });
            cur_start = pc;
        }
        block_of_pc[pc] = blocks.len();
    }
    blocks.push(Block {
        start: cur_start,
        end: n,
        succs: Vec::new(),
        use_s: BitSet::new(usize::from(num_scalars)),
        def_s: BitSet::new(usize::from(num_scalars)),
        use_o: BitSet::new(usize::from(num_objs)),
        def_o: BitSet::new(usize::from(num_objs)),
        live_in_s: BitSet::new(usize::from(num_scalars)),
        live_out_s: BitSet::new(usize::from(num_scalars)),
        live_in_o: BitSet::new(usize::from(num_objs)),
        live_out_o: BitSet::new(usize::from(num_objs)),
    });

    let mut eff = OpEffects::default();
    for block in &mut blocks {
        let start = block.start;
        let end = block.end;
        let last_pc = end - 1;
        let last_op = ops[last_pc];

        let tbl = switch_table_len(last_op);
        if tbl > 0 {
            for offset in 1..=tbl {
                if let Some(&Op::Jump { target }) = ops.get(last_pc + offset)
                    && (target as usize) < n
                {
                    let succ = block_of_pc[target as usize];
                    if !block.succs.contains(&succ) {
                        block.succs.push(succ);
                    }
                }
            }
        } else {
            if let Some(target) = jump_target(last_op)
                && (target as usize) < n
            {
                block.succs.push(block_of_pc[target as usize]);
            }
            if !is_unconditional_stop(last_op) && end < n {
                let succ = block_of_pc[end];
                if !block.succs.contains(&succ) {
                    block.succs.push(succ);
                }
            }
        }

        // Compute block use/def summaries.
        for pc in start..end {
            if is_switch_entry[pc] {
                continue;
            }
            collect_op_effects(ops[pc], num_scalars, num_objs, module, &mut eff);
            for &r in &eff.reads_s {
                if !block.def_s.contains(r) {
                    block.use_s.insert(r);
                }
            }
            if let Some(from) = eff.reads_s_from {
                for r in from..num_scalars {
                    if !block.def_s.contains(r) {
                        block.use_s.insert(r);
                    }
                }
            }
            for &r in &eff.reads_o {
                if !block.def_o.contains(r) {
                    block.use_o.insert(r);
                }
            }
            if let Some(from) = eff.reads_o_from {
                for r in from..num_objs {
                    if !block.def_o.contains(r) {
                        block.use_o.insert(r);
                    }
                }
            }
            for &w in &eff.writes_s {
                block.def_s.insert(w);
            }
            for &w in &eff.writes_o {
                block.def_o.insert(w);
            }
        }
    }

    // Iterate backward dataflow to fixed point.
    let mut tmp_out_s = BitSet::new(usize::from(num_scalars));
    let mut tmp_out_o = BitSet::new(usize::from(num_objs));
    loop {
        let mut changed = false;
        for b in (0..blocks.len()).rev() {
            tmp_out_s.clear_all();
            tmp_out_o.clear_all();
            for si in 0..blocks[b].succs.len() {
                let succ = blocks[b].succs[si];
                tmp_out_s.union_from(&blocks[succ].live_in_s);
                tmp_out_o.union_from(&blocks[succ].live_in_o);
            }
            let out_s_changed = blocks[b].live_out_s.union_from(&tmp_out_s)
                || blocks[b].live_out_s != tmp_out_s;
            let out_o_changed = blocks[b].live_out_o.union_from(&tmp_out_o)
                || blocks[b].live_out_o != tmp_out_o;
            if out_s_changed {
                blocks[b].live_out_s = tmp_out_s.clone();
                changed = true;
            }
            if out_o_changed {
                blocks[b].live_out_o = tmp_out_o.clone();
                changed = true;
            }
            let blk = &mut blocks[b];
            changed |= blk.live_in_s.assign_and_not_union(
                &blk.use_s,
                &blk.live_out_s,
                &blk.def_s,
            );
            changed |= blk.live_in_o.assign_and_not_union(
                &blk.use_o,
                &blk.live_out_o,
                &blk.def_o,
            );
        }
        if !changed {
            break;
        }
    }

    // Walk backward within each block to promote dead-source moves & fuse adjacent ops.
    let mut removed = vec![false; n];
    let mut any_removed = false;

    for block in &blocks {
        let mut live_s = block.live_out_s.clone();
        let mut live_o = block.live_out_o.clone();
        let mut live_s_after_next = live_s.clone();
        let mut live_o_after_next = live_o.clone();

        for pc in (block.start..block.end).rev() {
            if is_switch_entry[pc] {
                continue;
            }
            let op = ops[pc];

            // 1. Dead-register object moves
            match op {
                Op::MoveObj { dst_obj, src } if src != dst_obj && !live_o.contains(src) => {
                    ops[pc] = Op::TakeObj { dst_obj, src };
                }
                Op::ListAppendObj { list_obj, val_obj }
                    if val_obj != list_obj && !live_o.contains(val_obj) =>
                {
                    ops[pc] = Op::ListAppendObjMove { list_obj, val_obj };
                }
                Op::NewRecord { dst_obj, desc_idx } => {
                    if let Some(desc) = module.records.get(desc_idx as usize)
                        && all_distinct_nonempty(&desc.obj_regs)
                        && desc.obj_regs.iter().all(|&r| !live_o.contains(r))
                    {
                        ops[pc] = Op::NewRecordMove { dst_obj, desc_idx };
                    }
                }
                _ => {}
            }

            // 2. Superinstruction fusion with pc + 1 (strictly intra-block)
            let mut fused = false;
            if pc + 1 < block.end && !removed[pc + 1] && !is_switch_entry[pc + 1] {
                match (ops[pc], ops[pc + 1]) {
                    (
                        Op::GetFieldObj { dst_obj: t, rec_obj, field_idx },
                        Op::StrLen { dst_s, str_obj },
                    ) if str_obj == t && !live_o_after_next.contains(t) => {
                        ops[pc] = Op::GetFieldStrLen { dst_s, rec_obj, field_idx };
                        removed[pc + 1] = true;
                        any_removed = true;
                        fused = true;
                    }
                    (
                        Op::GetFieldObj { dst_obj: t, rec_obj, field_idx },
                        Op::ListLen { dst_s, list_obj },
                    ) if list_obj == t && !live_o_after_next.contains(t) => {
                        ops[pc] = Op::GetFieldListLen { dst_s, rec_obj, field_idx };
                        removed[pc + 1] = true;
                        any_removed = true;
                        fused = true;
                    }
                    (
                        Op::GetFieldScalar { dst_s: t, rec_obj, field_idx },
                        Op::AddInt { dst, a, b },
                    ) if dst != t
                        && !live_s_after_next.contains(t)
                        && ((a == t && b != t) || (b == t && a != t)) =>
                    {
                        let other = if a == t { b } else { a };
                        ops[pc] = Op::AddIntFieldScalar {
                            dst_s: dst,
                            a_s: other,
                            rec_obj,
                            field_idx,
                        };
                        removed[pc + 1] = true;
                        any_removed = true;
                        fused = true;
                    }
                    _ => {}
                }
            }

            if fused {
                // Recompute live_s / live_o before the fused instruction from after pc + 1.
                live_s.words.copy_from_slice(&live_s_after_next.words);
                live_o.words.copy_from_slice(&live_o_after_next.words);
                live_s_after_next.words.copy_from_slice(&live_s.words);
                live_o_after_next.words.copy_from_slice(&live_o.words);
                step_liveness_backward(
                    ops[pc],
                    num_scalars,
                    num_objs,
                    module,
                    &mut eff,
                    &mut live_s,
                    &mut live_o,
                );
            } else {
                live_s_after_next.words.copy_from_slice(&live_s.words);
                live_o_after_next.words.copy_from_slice(&live_o.words);
                step_liveness_backward(
                    ops[pc],
                    num_scalars,
                    num_objs,
                    module,
                    &mut eff,
                    &mut live_s,
                    &mut live_o,
                );
            }
        }
    }

    if any_removed {
        let mut old_to_new = vec![0u32; n];
        let mut next_pc = 0u32;
        for old_pc in 0..n {
            old_to_new[old_pc] = next_pc;
            if !removed[old_pc] {
                next_pc += 1;
            }
        }
        let mut compacted = Vec::with_capacity(next_pc as usize);
        for (old_pc, mut op) in ops.iter().copied().enumerate() {
            if !removed[old_pc] {
                remap_branch_target(&mut op, &old_to_new);
                compacted.push(op);
            }
        }
        *ops = compacted;
    }
}
