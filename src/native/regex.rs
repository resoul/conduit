//! Zero-dependency linear-time O(N * M) Thompson NFA / PikeVM regular expression engine.

use std::sync::Arc;

use crate::vm::value::{
    ListStorage, Obj, SCHEMA_REGEX_ERROR, SCHEMA_REGEX_MATCH, StructData,
};

pub const REGEX_COMPILE: u8 = 0;
pub const REGEX_IS_MATCH: u8 = 1;
pub const REGEX_FIND: u8 = 2;
pub const REGEX_FIND_ALL: u8 = 3;
pub const REGEX_CAPTURES: u8 = 4;
pub const REGEX_REPLACE: u8 = 5;
pub const REGEX_REPLACE_ALL: u8 = 6;
pub const REGEX_SPLIT: u8 = 7;

pub const MAX_PATTERN_BYTES: usize = 8 * 1024;
pub const MAX_NESTING_DEPTH: usize = 64;
pub const MAX_CAPTURE_GROUPS: usize = 64;
pub const MAX_REPEAT_COUNT: usize = 256;
pub const MAX_NFA_STATES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexCompileError {
    pub kind: &'static str,
    pub message: String,
}

impl RegexCompileError {
    fn syntax(msg: impl Into<String>) -> Self {
        Self {
            kind: "syntax_error",
            message: msg.into(),
        }
    }

    fn limit(msg: impl Into<String>) -> Self {
        Self {
            kind: "limit_exceeded",
            message: msg.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorKind {
    Start,
    End,
    WordBoundary,
    NonWordBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shorthand {
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
}

impl Shorthand {
    #[inline]
    fn matches(self, c: char) -> bool {
        match self {
            Self::Digit => c.is_ascii_digit(),
            Self::NonDigit => !c.is_ascii_digit(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::NonWord => !(c.is_ascii_alphanumeric() || c == '_'),
            Self::Space => matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b'),
            Self::NonSpace => !matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b'),
        }
    }
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CharClass {
    negated: bool,
    ranges: Vec<(char, char)>,
    shorthands: Vec<Shorthand>,
}

impl CharClass {
    fn matches(&self, c: char) -> bool {
        let mut hit = false;
        for &(lo, hi) in &self.ranges {
            if c >= lo && c <= hi {
                hit = true;
                break;
            }
        }
        if !hit {
            for &sh in &self.shorthands {
                if sh.matches(c) {
                    hit = true;
                    break;
                }
            }
        }
        if self.negated { !hit } else { hit }
    }
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Literal(char),
    Any,
    Shorthand(Shorthand),
    Class(CharClass),
    Anchor(AnchorKind),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    Group {
        capture_idx: Option<usize>,
        inner: Box<Ast>,
    },
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
    next_group: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
            next_group: 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn rest_starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn parse(&mut self) -> Result<(Ast, usize), RegexCompileError> {
        let ast = self.parse_alt()?;
        if let Some(c) = self.peek() {
            return Err(RegexCompileError::syntax(format!(
                "Unexpected character '{}' at byte {}",
                c, self.pos
            )));
        }
        Ok((ast, self.next_group - 1))
    }

    fn parse_alt(&mut self) -> Result<Ast, RegexCompileError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast, RegexCompileError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            let atom = self.parse_atom()?;
            let repeated = self.parse_quantifier(atom)?;
            items.push(repeated);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_atom(&mut self) -> Result<Ast, RegexCompileError> {
        let pos = self.pos;
        let c = self.next_char().ok_or_else(|| {
            RegexCompileError::syntax("Unexpected end of pattern")
        })?;
        match c {
            '*' | '+' | '?' | '{' | ']' => Err(RegexCompileError::syntax(format!(
                "Dangling quantifier or bracket '{}' at byte {}",
                c, pos
            ))),
            '.' => Ok(Ast::Any),
            '^' => Ok(Ast::Anchor(AnchorKind::Start)),
            '$' => Ok(Ast::Anchor(AnchorKind::End)),
            '[' => self.parse_class(),
            '(' => self.parse_group(),
            '\\' => self.parse_escape(),
            _ => Ok(Ast::Literal(c)),
        }
    }

    fn parse_escape(&mut self) -> Result<Ast, RegexCompileError> {
        let c = self.next_char().ok_or_else(|| {
            RegexCompileError::syntax("Trailing '\\' in pattern")
        })?;
        match c {
            'd' => Ok(Ast::Shorthand(Shorthand::Digit)),
            'D' => Ok(Ast::Shorthand(Shorthand::NonDigit)),
            'w' => Ok(Ast::Shorthand(Shorthand::Word)),
            'W' => Ok(Ast::Shorthand(Shorthand::NonWord)),
            's' => Ok(Ast::Shorthand(Shorthand::Space)),
            'S' => Ok(Ast::Shorthand(Shorthand::NonSpace)),
            'b' => Ok(Ast::Anchor(AnchorKind::WordBoundary)),
            'B' => Ok(Ast::Anchor(AnchorKind::NonWordBoundary)),
            'n' => Ok(Ast::Literal('\n')),
            'r' => Ok(Ast::Literal('\r')),
            't' => Ok(Ast::Literal('\t')),
            c if !c.is_ascii_alphanumeric() => Ok(Ast::Literal(c)),
            other => Err(RegexCompileError::syntax(format!(
                "Unsupported escape sequence '\\{}'",
                other
            ))),
        }
    }

    fn parse_class_escape(&mut self) -> Result<(Option<char>, Option<Shorthand>), RegexCompileError> {
        let c = self.next_char().ok_or_else(|| {
            RegexCompileError::syntax("Trailing '\\' inside character class")
        })?;
        match c {
            'd' => Ok((None, Some(Shorthand::Digit))),
            'D' => Ok((None, Some(Shorthand::NonDigit))),
            'w' => Ok((None, Some(Shorthand::Word))),
            'W' => Ok((None, Some(Shorthand::NonWord))),
            's' => Ok((None, Some(Shorthand::Space))),
            'S' => Ok((None, Some(Shorthand::NonSpace))),
            'n' => Ok((Some('\n'), None)),
            'r' => Ok((Some('\r'), None)),
            't' => Ok((Some('\t'), None)),
            c if !c.is_ascii_alphanumeric() => Ok((Some(c), None)),
            other => Err(RegexCompileError::syntax(format!(
                "Unsupported class escape '\\{}'",
                other
            ))),
        }
    }

    fn parse_class(&mut self) -> Result<Ast, RegexCompileError> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut shorthands = Vec::new();
        let mut first = true;

        loop {
            let Some(c) = self.peek() else {
                return Err(RegexCompileError::syntax("Unclosed character class '['"));
            };
            if c == ']' && !first {
                self.pos += 1;
                break;
            }
            first = false;
            self.pos += c.len_utf8();
            let (ch_opt, sh_opt) = if c == '\\' {
                self.parse_class_escape()?
            } else {
                (Some(c), None)
            };
            if let Some(sh) = sh_opt {
                shorthands.push(sh);
                continue;
            }
            let start_c = ch_opt.unwrap();
            if self.peek() == Some('-') {
                let save_pos = self.pos;
                self.pos += 1;
                if self.peek() == Some(']') || self.peek().is_none() {
                    ranges.push((start_c, start_c));
                    self.pos = save_pos;
                } else {
                    let end_raw = self.next_char().unwrap();
                    let end_opt = if end_raw == '\\' {
                        let (ec, esh) = self.parse_class_escape()?;
                        if esh.is_some() {
                            return Err(RegexCompileError::syntax(
                                "Character class range cannot end with shorthand class",
                            ));
                        }
                        ec.unwrap()
                    } else {
                        end_raw
                    };
                    if start_c > end_opt {
                        return Err(RegexCompileError::syntax(format!(
                            "Invalid character class range '{}-{}'",
                            start_c, end_opt
                        )));
                    }
                    ranges.push((start_c, end_opt));
                }
            } else {
                ranges.push((start_c, start_c));
            }
        }

        Ok(Ast::Class(CharClass {
            negated,
            ranges,
            shorthands,
        }))
    }

    fn parse_group(&mut self) -> Result<Ast, RegexCompileError> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            return Err(RegexCompileError::limit(format!(
                "Pattern nesting depth exceeds limit of {}",
                MAX_NESTING_DEPTH
            )));
        }
        let capture_idx = if self.rest_starts_with("?:") {
            self.pos += 2;
            None
        } else {
            if self.next_group > MAX_CAPTURE_GROUPS {
                return Err(RegexCompileError::limit(format!(
                    "Pattern exceeds maximum of {} capture groups",
                    MAX_CAPTURE_GROUPS
                )));
            }
            let idx = self.next_group;
            self.next_group += 1;
            Some(idx)
        };
        let inner = self.parse_alt()?;
        if self.next_char() != Some(')') {
            return Err(RegexCompileError::syntax("Unclosed group '('"));
        }
        self.depth -= 1;
        Ok(Ast::Group {
            capture_idx,
            inner: Box::new(inner),
        })
    }

    fn parse_quantifier(&mut self, mut atom: Ast) -> Result<Ast, RegexCompileError> {
        loop {
            let (min, max) = match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    (0, None)
                }
                Some('+') => {
                    self.pos += 1;
                    (1, None)
                }
                Some('?') => {
                    self.pos += 1;
                    (0, Some(1))
                }
                Some('{') => self.parse_counted_repeat()?,
                _ => break,
            };
            if matches!(atom, Ast::Anchor(_)) {
                return Err(RegexCompileError::syntax(
                    "Anchors cannot have repetition quantifiers",
                ));
            }
            let greedy = if self.peek() == Some('?') {
                self.pos += 1;
                false
            } else {
                true
            };
            if matches!(self.peek(), Some('*' | '+' | '?')) {
                return Err(RegexCompileError::syntax("Nested quantifiers without group"));
            }
            atom = Ast::Repeat {
                inner: Box::new(atom),
                min,
                max,
                greedy,
            };
        }
        Ok(atom)
    }

    fn parse_counted_repeat(&mut self) -> Result<(usize, Option<usize>), RegexCompileError> {
        self.pos += 1; // '{'
        let min = self.read_repeat_num()?;
        let max = match self.peek() {
            Some('}') => {
                self.pos += 1;
                Some(min)
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    None
                } else {
                    let m = self.read_repeat_num()?;
                    if self.next_char() != Some('}') {
                        return Err(RegexCompileError::syntax("Unclosed repetition quantifier '{'"));
                    }
                    if m < min {
                        return Err(RegexCompileError::syntax(format!(
                            "Repetition max {} is less than min {}",
                            m, min
                        )));
                    }
                    Some(m)
                }
            }
            _ => return Err(RegexCompileError::syntax("Malformed repetition quantifier '{...}'")),
        };
        if min > MAX_REPEAT_COUNT || max.is_some_and(|m| m > MAX_REPEAT_COUNT) {
            return Err(RegexCompileError::limit(format!(
                "Repetition count exceeds limit of {}",
                MAX_REPEAT_COUNT
            )));
        }
        Ok((min, max))
    }

    fn read_repeat_num(&mut self) -> Result<usize, RegexCompileError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(RegexCompileError::syntax("Expected digit in '{...}' quantifier"));
        }
        self.src[start..self.pos].parse::<usize>().map_err(|_| {
            RegexCompileError::limit(format!(
                "Repetition count exceeds limit of {}",
                MAX_REPEAT_COUNT
            ))
        })
    }
}

#[derive(Debug, Clone)]
enum Inst {
    Match,
    Char(char),
    Any,
    Class(CharClass),
    Shorthand(Shorthand),
    Assert(AnchorKind),
    Split(usize, usize),
    Jump(usize),
    Save(usize),
}

/// Compiled linear-time Thompson NFA regular expression.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    insts: Vec<Inst>,
    num_groups: usize,
    anchored_start: bool,
    literal_prefix: String,
}

fn ast_is_start_anchored(ast: &Ast) -> bool {
    match ast {
        Ast::Anchor(AnchorKind::Start) => true,
        Ast::Group { inner, .. } => ast_is_start_anchored(inner),
        Ast::Concat(items) => items
            .iter()
            .find(|item| !matches!(item, Ast::Empty))
            .is_some_and(ast_is_start_anchored),
        Ast::Repeat { inner, min, .. } if *min >= 1 => ast_is_start_anchored(inner),
        Ast::Alt(branches) => !branches.is_empty() && branches.iter().all(ast_is_start_anchored),
        _ => false,
    }
}

fn extract_literal_prefix(ast: &Ast, out: &mut String) -> bool {
    if out.len() >= 64 {
        return false;
    }
    match ast {
        Ast::Empty => true,
        Ast::Literal(c) => {
            out.push(*c);
            out.len() < 64
        }
        Ast::Group { inner, .. } => extract_literal_prefix(inner, out),
        Ast::Concat(items) => {
            for item in items {
                if !extract_literal_prefix(item, out) {
                    return false;
                }
            }
            true
        }
        Ast::Repeat {
            inner, min, max, ..
        } if *min >= 1 => {
            for _ in 0..*min {
                if !extract_literal_prefix(inner, out) {
                    return false;
                }
            }
            *max == Some(*min)
        }
        _ => false,
    }
}

struct Compiler {
    insts: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, RegexCompileError> {
        if self.insts.len() >= MAX_NFA_STATES {
            return Err(RegexCompileError::limit(format!(
                "Compiled regex exceeds limit of {} NFA states",
                MAX_NFA_STATES
            )));
        }
        let idx = self.insts.len();
        self.insts.push(inst);
        Ok(idx)
    }

    fn compile_ast(&mut self, ast: &Ast) -> Result<(), RegexCompileError> {
        match ast {
            Ast::Empty => Ok(()),
            Ast::Literal(c) => {
                self.emit(Inst::Char(*c))?;
                Ok(())
            }
            Ast::Any => {
                self.emit(Inst::Any)?;
                Ok(())
            }
            Ast::Shorthand(sh) => {
                self.emit(Inst::Shorthand(*sh))?;
                Ok(())
            }
            Ast::Class(cc) => {
                self.emit(Inst::Class(cc.clone()))?;
                Ok(())
            }
            Ast::Anchor(ak) => {
                self.emit(Inst::Assert(*ak))?;
                Ok(())
            }
            Ast::Concat(items) => {
                for item in items {
                    self.compile_ast(item)?;
                }
                Ok(())
            }
            Ast::Group { capture_idx, inner } => {
                if let Some(g) = capture_idx {
                    self.emit(Inst::Save(g * 2))?;
                    self.compile_ast(inner)?;
                    self.emit(Inst::Save(g * 2 + 1))?;
                } else {
                    self.compile_ast(inner)?;
                }
                Ok(())
            }
            Ast::Alt(branches) => self.compile_alt(branches),
            Ast::Repeat {
                inner,
                min,
                max,
                greedy,
            } => {
                for _ in 0..*min {
                    self.compile_ast(inner)?;
                }
                match max {
                    None => {
                        // Zero-or-more loop after min required occurrences.
                        let split_pc = self.emit(Inst::Split(0, 0))?;
                        let body_pc = self.insts.len();
                        self.compile_ast(inner)?;
                        // Prevent infinite epsilon-loop on empty-matching bodies? PikeVM visited[] deduplicates!
                        self.emit(Inst::Jump(split_pc))?;
                        let exit_pc = self.insts.len();
                        self.insts[split_pc] = if *greedy {
                            Inst::Split(body_pc, exit_pc)
                        } else {
                            Inst::Split(exit_pc, body_pc)
                        };
                    }
                    Some(max_val) => {
                        let optional_count = max_val.saturating_sub(*min);
                        for _ in 0..optional_count {
                            let split_pc = self.emit(Inst::Split(0, 0))?;
                            let body_pc = self.insts.len();
                            self.compile_ast(inner)?;
                            let exit_pc = self.insts.len();
                            self.insts[split_pc] = if *greedy {
                                Inst::Split(body_pc, exit_pc)
                            } else {
                                Inst::Split(exit_pc, body_pc)
                            };
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn compile_alt(&mut self, branches: &[Ast]) -> Result<(), RegexCompileError> {
        if branches.len() == 1 {
            return self.compile_ast(&branches[0]);
        }
        let mut jumps = Vec::with_capacity(branches.len() - 1);
        for (i, branch) in branches.iter().enumerate() {
            if i < branches.len() - 1 {
                let split_pc = self.emit(Inst::Split(0, 0))?;
                let left_pc = self.insts.len();
                self.compile_ast(branch)?;
                let jmp_pc = self.emit(Inst::Jump(0))?;
                let right_pc = self.insts.len();
                self.insts[split_pc] = Inst::Split(left_pc, right_pc);
                jumps.push(jmp_pc);
            } else {
                self.compile_ast(branch)?;
            }
        }
        let after_pc = self.insts.len();
        for jmp_pc in jumps {
            self.insts[jmp_pc] = Inst::Jump(after_pc);
        }
        Ok(())
    }
}

/// Compiles `pattern` into a linear-time Thompson NFA.
pub fn compile_regex(pattern: &str) -> Result<CompiledRegex, RegexCompileError> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(RegexCompileError::limit(format!(
            "Pattern length {} exceeds limit of {} bytes",
            pattern.len(),
            MAX_PATTERN_BYTES
        )));
    }
    let mut parser = Parser::new(pattern);
    let (ast, num_groups) = parser.parse()?;
    let mut compiler = Compiler {
        insts: Vec::with_capacity(32),
    };
    compiler.emit(Inst::Save(0))?;
    compiler.compile_ast(&ast)?;
    compiler.emit(Inst::Save(1))?;
    compiler.emit(Inst::Match)?;
    let anchored_start = ast_is_start_anchored(&ast);
    let mut literal_prefix = String::new();
    if !anchored_start {
        extract_literal_prefix(&ast, &mut literal_prefix);
    }
    Ok(CompiledRegex {
        insts: compiler.insts,
        num_groups,
        anchored_start,
        literal_prefix,
    })
}

#[derive(Clone, Copy)]
struct SpanThread {
    pc: usize,
    start: usize,
    end: usize,
}

struct SpanScratch {
    state: PikeState,
    curr: Vec<SpanThread>,
    next: Vec<SpanThread>,
}

impl SpanScratch {
    fn new(n_insts: usize) -> Self {
        Self {
            state: PikeState::new(n_insts),
            curr: Vec::with_capacity(16),
            next: Vec::with_capacity(16),
        }
    }
}

#[inline]
fn eval_anchor(kind: AnchorKind, prev_char: Option<char>, next_char: Option<char>) -> bool {
    match kind {
        AnchorKind::Start => prev_char.is_none(),
        AnchorKind::End => next_char.is_none(),
        AnchorKind::WordBoundary => {
            prev_char.is_some_and(is_word_char) != next_char.is_some_and(is_word_char)
        }
        AnchorKind::NonWordBoundary => {
            prev_char.is_some_and(is_word_char) == next_char.is_some_and(is_word_char)
        }
    }
}

#[derive(Clone)]
struct Thread {
    pc: usize,
    slots: Vec<Option<usize>>,
}

struct PikeState {
    visited: Vec<u32>,
    epoch: u32,
}

impl PikeState {
    fn new(n_insts: usize) -> Self {
        Self {
            visited: vec![0; n_insts],
            epoch: 0,
        }
    }

    fn next_epoch(&mut self) -> u32 {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited.fill(0);
            self.epoch = 1;
        }
        self.epoch
    }
}

impl CompiledRegex {
    fn add_thread_no_slots(
        &self,
        list: &mut Vec<usize>,
        pc: usize,
        prev_char: Option<char>,
        next_char: Option<char>,
        state: &mut PikeState,
    ) {
        let mut stack = Vec::with_capacity(8);
        stack.push(pc);
        while let Some(cur) = stack.pop() {
            if state.visited[cur] == state.epoch {
                continue;
            }
            state.visited[cur] = state.epoch;
            match &self.insts[cur] {
                Inst::Jump(target) => stack.push(*target),
                Inst::Save(_) => stack.push(cur + 1),
                Inst::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::Assert(ak) => {
                    if eval_anchor(*ak, prev_char, next_char) {
                        stack.push(cur + 1);
                    }
                }
                _ => list.push(cur),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<Thread>,
        pc: usize,
        slots: Vec<Option<usize>>,
        byte_pos: usize,
        prev_char: Option<char>,
        next_char: Option<char>,
        state: &mut PikeState,
    ) {
        let mut stack: Vec<(usize, Vec<Option<usize>>)> = Vec::with_capacity(8);
        stack.push((pc, slots));
        while let Some((cur, mut cur_slots)) = stack.pop() {
            if state.visited[cur] == state.epoch {
                continue;
            }
            state.visited[cur] = state.epoch;
            match &self.insts[cur] {
                Inst::Jump(target) => {
                    stack.push((*target, cur_slots));
                }
                Inst::Save(slot) => {
                    if *slot < cur_slots.len() {
                        cur_slots[*slot] = Some(byte_pos);
                    }
                    stack.push((cur + 1, cur_slots));
                }
                Inst::Split(a, b) => {
                    stack.push((*b, cur_slots.clone()));
                    stack.push((*a, cur_slots));
                }
                Inst::Assert(ak) => {
                    if eval_anchor(*ak, prev_char, next_char) {
                        stack.push((cur + 1, cur_slots));
                    }
                }
                _ => list.push(Thread {
                    pc: cur,
                    slots: cur_slots,
                }),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_thread_span(
        &self,
        list: &mut Vec<SpanThread>,
        pc: usize,
        start: usize,
        end: usize,
        byte_pos: usize,
        prev_char: Option<char>,
        next_char: Option<char>,
        state: &mut PikeState,
    ) {
        let mut stack = Vec::with_capacity(8);
        stack.push((pc, start, end));
        while let Some((cur, mut cur_s, mut cur_e)) = stack.pop() {
            if state.visited[cur] == state.epoch {
                continue;
            }
            state.visited[cur] = state.epoch;
            match &self.insts[cur] {
                Inst::Jump(target) => stack.push((*target, cur_s, cur_e)),
                Inst::Save(slot) => {
                    if *slot == 0 {
                        cur_s = byte_pos;
                    } else if *slot == 1 {
                        cur_e = byte_pos;
                    }
                    stack.push((cur + 1, cur_s, cur_e));
                }
                Inst::Split(a, b) => {
                    stack.push((*b, cur_s, cur_e));
                    stack.push((*a, cur_s, cur_e));
                }
                Inst::Assert(ak) => {
                    if eval_anchor(*ak, prev_char, next_char) {
                        stack.push((cur + 1, cur_s, cur_e));
                    }
                }
                _ => list.push(SpanThread {
                    pc: cur,
                    start: cur_s,
                    end: cur_e,
                }),
            }
        }
    }

    #[inline]
    fn inst_matches_char(&self, pc: usize, ch: Option<char>) -> Option<usize> {
        match &self.insts[pc] {
            Inst::Char(expected) if ch == Some(*expected) => Some(ch.unwrap().len_utf8()),
            Inst::Any => ch.filter(|&c| c != '\n').map(char::len_utf8),
            Inst::Shorthand(sh) => ch.filter(|&c| sh.matches(c)).map(char::len_utf8),
            Inst::Class(cc) => ch.filter(|&c| cc.matches(c)).map(char::len_utf8),
            _ => None,
        }
    }

    /// Returns `true` if `text` matches anywhere.
    pub fn is_match(&self, text: &str) -> bool {
        let mut state = PikeState::new(self.insts.len());
        let mut curr = Vec::with_capacity(16);
        let mut next = Vec::with_capacity(16);
        let has_prefix = !self.literal_prefix.is_empty();

        let mut byte_pos = if has_prefix {
            let Some(rel) = text.find(&self.literal_prefix) else {
                return false;
            };
            rel
        } else {
            0
        };
        let mut prev_char = if byte_pos > 0 {
            text[..byte_pos].chars().next_back()
        } else {
            None
        };
        let mut chars = text[byte_pos..].chars();
        let mut cur_char = chars.next();
        let mut peek_after = chars.next();

        state.next_epoch();
        self.add_thread_no_slots(&mut curr, 0, prev_char, cur_char, &mut state);

        loop {
            state.next_epoch();
            let mut matched = false;
            for &pc in &curr {
                if matches!(self.insts[pc], Inst::Match) {
                    matched = true;
                    break;
                }
                if self.inst_matches_char(pc, cur_char).is_some() {
                    self.add_thread_no_slots(&mut next, pc + 1, cur_char, peek_after, &mut state);
                }
            }
            if matched {
                return true;
            }
            let Some(ch) = cur_char else {
                return false;
            };
            byte_pos += ch.len_utf8();
            prev_char = Some(ch);
            cur_char = peek_after;
            peek_after = chars.next();
            curr.clear();
            std::mem::swap(&mut curr, &mut next);

            if self.anchored_start {
                if curr.is_empty() {
                    return false;
                }
            } else if has_prefix {
                if curr.is_empty() {
                    let Some(rel) = text[byte_pos..].find(&self.literal_prefix) else {
                        return false;
                    };
                    if rel > 0 {
                        byte_pos += rel;
                        prev_char = text[..byte_pos].chars().next_back();
                        chars = text[byte_pos..].chars();
                        cur_char = chars.next();
                        peek_after = chars.next();
                    }
                    self.add_thread_no_slots(&mut curr, 0, prev_char, cur_char, &mut state);
                } else if text[byte_pos..].starts_with(&self.literal_prefix) {
                    self.add_thread_no_slots(&mut curr, 0, prev_char, cur_char, &mut state);
                }
            } else {
                self.add_thread_no_slots(&mut curr, 0, prev_char, cur_char, &mut state);
            }
        }
    }

    fn exec_span_with_scratch(
        &self,
        text: &str,
        start_offset: usize,
        scratch: &mut SpanScratch,
    ) -> Option<(usize, usize)> {
        if start_offset > text.len() || (self.anchored_start && start_offset > 0) {
            return None;
        }
        scratch.curr.clear();
        scratch.next.clear();
        let has_prefix = !self.literal_prefix.is_empty();
        let mut best_match: Option<(usize, usize)> = None;

        let mut byte_pos = if has_prefix {
            let rel = text[start_offset..].find(&self.literal_prefix)?;
            start_offset + rel
        } else {
            start_offset
        };
        let mut prev_char = if byte_pos > 0 {
            text[..byte_pos].chars().next_back()
        } else {
            None
        };
        let mut chars = text[byte_pos..].chars();
        let mut cur_char = chars.next();
        let mut peek_after = chars.next();

        scratch.state.next_epoch();
        self.add_thread_span(
            &mut scratch.curr,
            0,
            usize::MAX,
            usize::MAX,
            byte_pos,
            prev_char,
            cur_char,
            &mut scratch.state,
        );

        loop {
            if scratch.curr.is_empty() {
                if best_match.is_some() || self.anchored_start {
                    break;
                }
                if has_prefix {
                    let Some(rel) = text[byte_pos..].find(&self.literal_prefix) else {
                        break;
                    };
                    if rel > 0 {
                        byte_pos += rel;
                        prev_char = text[..byte_pos].chars().next_back();
                        chars = text[byte_pos..].chars();
                        cur_char = chars.next();
                        peek_after = chars.next();
                    }
                    scratch.state.next_epoch();
                    self.add_thread_span(
                        &mut scratch.curr,
                        0,
                        usize::MAX,
                        usize::MAX,
                        byte_pos,
                        prev_char,
                        cur_char,
                        &mut scratch.state,
                    );
                }
            }

            scratch.state.next_epoch();
            let active_len = scratch.curr.len();
            for i in 0..active_len {
                let t = scratch.curr[i];
                if matches!(self.insts[t.pc], Inst::Match) {
                    best_match = Some((t.start, t.end));
                    break;
                }
                if let Some(clen) = self.inst_matches_char(t.pc, cur_char) {
                    self.add_thread_span(
                        &mut scratch.next,
                        t.pc + 1,
                        t.start,
                        t.end,
                        byte_pos + clen,
                        cur_char,
                        peek_after,
                        &mut scratch.state,
                    );
                }
            }

            let Some(ch) = cur_char else {
                break;
            };
            byte_pos += ch.len_utf8();
            prev_char = Some(ch);
            cur_char = peek_after;
            peek_after = chars.next();
            scratch.curr.clear();
            std::mem::swap(&mut scratch.curr, &mut scratch.next);

            if best_match.is_none() && !self.anchored_start {
                if has_prefix {
                    if text[byte_pos..].starts_with(&self.literal_prefix) {
                        self.add_thread_span(
                            &mut scratch.curr,
                            0,
                            usize::MAX,
                            usize::MAX,
                            byte_pos,
                            prev_char,
                            cur_char,
                            &mut scratch.state,
                        );
                    }
                } else {
                    self.add_thread_span(
                        &mut scratch.curr,
                        0,
                        usize::MAX,
                        usize::MAX,
                        byte_pos,
                        prev_char,
                        cur_char,
                        &mut scratch.state,
                    );
                }
            }
        }

        best_match
    }

    fn exec_captures(&self, text: &str) -> Option<Vec<Option<usize>>> {
        let slot_len = (self.num_groups + 1) * 2;
        let has_prefix = !self.literal_prefix.is_empty();
        let mut state = PikeState::new(self.insts.len());
        let mut curr: Vec<Thread> = Vec::with_capacity(16);
        let mut next: Vec<Thread> = Vec::with_capacity(16);
        let mut best_match: Option<Vec<Option<usize>>> = None;

        let mut byte_pos = if has_prefix {
            text.find(&self.literal_prefix)?
        } else {
            0
        };
        let mut prev_char = if byte_pos > 0 {
            text[..byte_pos].chars().next_back()
        } else {
            None
        };
        let mut chars = text[byte_pos..].chars();
        let mut cur_char = chars.next();
        let mut peek_after = chars.next();

        state.next_epoch();
        self.add_thread(
            &mut curr,
            0,
            vec![None; slot_len],
            byte_pos,
            prev_char,
            cur_char,
            &mut state,
        );

        loop {
            if curr.is_empty() {
                if best_match.is_some() || self.anchored_start {
                    break;
                }
                if has_prefix {
                    let Some(rel) = text[byte_pos..].find(&self.literal_prefix) else {
                        break;
                    };
                    if rel > 0 {
                        byte_pos += rel;
                        prev_char = text[..byte_pos].chars().next_back();
                        chars = text[byte_pos..].chars();
                        cur_char = chars.next();
                        peek_after = chars.next();
                    }
                    state.next_epoch();
                    self.add_thread(
                        &mut curr,
                        0,
                        vec![None; slot_len],
                        byte_pos,
                        prev_char,
                        cur_char,
                        &mut state,
                    );
                }
            }

            state.next_epoch();
            let active = std::mem::take(&mut curr);
            for t in active {
                if matches!(self.insts[t.pc], Inst::Match) {
                    best_match = Some(t.slots);
                    break;
                }
                if let Some(clen) = self.inst_matches_char(t.pc, cur_char) {
                    self.add_thread(
                        &mut next,
                        t.pc + 1,
                        t.slots,
                        byte_pos + clen,
                        cur_char,
                        peek_after,
                        &mut state,
                    );
                }
            }

            let Some(ch) = cur_char else {
                break;
            };
            byte_pos += ch.len_utf8();
            prev_char = Some(ch);
            cur_char = peek_after;
            peek_after = chars.next();
            std::mem::swap(&mut curr, &mut next);

            if best_match.is_none() && !self.anchored_start {
                if has_prefix {
                    if text[byte_pos..].starts_with(&self.literal_prefix) {
                        self.add_thread(
                            &mut curr,
                            0,
                            vec![None; slot_len],
                            byte_pos,
                            prev_char,
                            cur_char,
                            &mut state,
                        );
                    }
                } else {
                    self.add_thread(
                        &mut curr,
                        0,
                        vec![None; slot_len],
                        byte_pos,
                        prev_char,
                        cur_char,
                        &mut state,
                    );
                }
            }
        }

        best_match
    }

    pub fn find_at(&self, text: &str, start_offset: usize) -> Option<(usize, usize)> {
        let mut scratch = SpanScratch::new(self.insts.len());
        self.exec_span_with_scratch(text, start_offset, &mut scratch)
    }

    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        self.find_at(text, 0)
    }

    pub fn find_all(&self, text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut scratch = SpanScratch::new(self.insts.len());
        let mut offset = 0usize;
        while offset <= text.len() {
            let Some((start, end)) = self.exec_span_with_scratch(text, offset, &mut scratch) else {
                break;
            };
            out.push((start, end));
            if end > start {
                offset = end;
            } else if let Some(ch) = text[end..].chars().next() {
                offset = end + ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    pub fn captures(&self, text: &str) -> Option<Vec<Option<(usize, usize)>>> {
        let slots = self.exec_captures(text)?;
        let mut out = Vec::with_capacity(self.num_groups + 1);
        for g in 0..=self.num_groups {
            let pair = match (slots[g * 2], slots[g * 2 + 1]) {
                (Some(s), Some(e)) => Some((s, e)),
                _ => None,
            };
            out.push(pair);
        }
        Some(out)
    }

    pub fn replace(&self, text: &str, replacement: &str) -> String {
        let Some((start, end)) = self.find(text) else {
            return text.to_string();
        };
        let mut out = String::with_capacity(text.len() - (end - start) + replacement.len());
        out.push_str(&text[..start]);
        out.push_str(replacement);
        out.push_str(&text[end..]);
        out
    }

    pub fn replace_all(&self, text: &str, replacement: &str) -> String {
        let matches = self.find_all(text);
        if matches.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for (start, end) in matches {
            out.push_str(&text[last..start]);
            out.push_str(replacement);
            last = end;
        }
        out.push_str(&text[last..]);
        out
    }

    pub fn split(&self, text: &str) -> Vec<String> {
        let matches = self.find_all(text);
        if matches.is_empty() {
            return vec![text.to_string()];
        }
        let mut parts = Vec::with_capacity(matches.len() + 1);
        let mut last = 0usize;
        for (start, end) in matches {
            parts.push(text[last..start].to_string());
            last = end;
        }
        parts.push(text[last..].to_string());
        parts
    }
}

pub fn make_regex_error(kind: &str, message: impl Into<String>) -> Obj {
    let mut rec = StructData::new(SCHEMA_REGEX_ERROR, 0, 2);
    rec.set_obj(0, Obj::str(kind));
    rec.set_obj(1, Obj::str(message));
    Obj::Record(Arc::new(rec))
}

pub fn make_match_obj(text: &str, start: usize, end: usize) -> Obj {
    let mut rec = StructData::new(SCHEMA_REGEX_MATCH, 2, 1);
    rec.set_scalar(0, start as u64);
    rec.set_scalar(1, end as u64);
    rec.set_obj(0, Obj::str(text));
    Obj::Record(Arc::new(rec))
}

pub fn compile_regex_obj(pattern: &str) -> Obj {
    match compile_regex(pattern) {
        Ok(re) => Obj::Regex(Arc::new(re)),
        Err(e) => make_regex_error(e.kind, e.message),
    }
}

pub fn regex_find_obj(re: &CompiledRegex, text: &str) -> Obj {
    match re.find(text) {
        Some((s, e)) => make_match_obj(&text[s..e], s, e),
        None => Obj::Empty,
    }
}

pub fn regex_find_all_obj(re: &CompiledRegex, text: &str) -> Obj {
    let items: Vec<Obj> = re
        .find_all(text)
        .into_iter()
        .map(|(s, e)| make_match_obj(&text[s..e], s, e))
        .collect();
    Obj::List(ListStorage::Obj(Arc::new(items)))
}

pub fn regex_captures_obj(re: &CompiledRegex, text: &str) -> Obj {
    let Some(caps) = re.captures(text) else {
        return Obj::Empty;
    };
    let items: Vec<Obj> = caps
        .into_iter()
        .map(|opt| match opt {
            Some((s, e)) => Obj::str(&text[s..e]),
            None => Obj::Empty,
        })
        .collect();
    Obj::List(ListStorage::Obj(Arc::new(items)))
}

pub fn regex_split_obj(re: &CompiledRegex, text: &str) -> Obj {
    let items: Vec<Obj> = re.split(text).into_iter().map(Obj::str).collect();
    Obj::List(ListStorage::Obj(Arc::new(items)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_syntax_groups_anchors_and_unicode() {
        let re = compile_regex(r"^(?:usr|adm):([a-z0-9_-]{2,5})\b").unwrap();
        assert!(re.is_match("usr:ab12!"));
        assert!(!re.is_match("usr:ab12cd"));
        let caps = re.captures("usr:bob_1 rest").unwrap();
        assert_eq!(caps[0], Some((0, 9)));
        assert_eq!(caps[1], Some((4, 9)));

        // Alternation, captures, optional missing group
        let re2 = compile_regex(r"(cat)|(dog)").unwrap();
        let caps2 = re2.captures("one dog").unwrap();
        assert_eq!(caps2[0], Some((4, 7)));
        assert_eq!(caps2[1], None);
        assert_eq!(caps2[2], Some((4, 7)));

        // Replace, replace_all, split, Unicode boundaries & empty matches
        let digits = compile_regex(r"\d+").unwrap();
        assert_eq!(digits.replace("id=12&v=34", "X"), "id=X&v=34");
        assert_eq!(digits.replace_all("id=12&v=34", "X"), "id=X&v=X");
        let sep = compile_regex(r"\s*,\s*").unwrap();
        assert_eq!(sep.split("a , b,  c"), vec!["a", "b", "c"]);

        let empty_re = compile_regex("a*").unwrap();
        assert_eq!(empty_re.find_all("б"), vec![(0, 0), (2, 2)]);
        assert_eq!(empty_re.replace_all("б", "-"), "-б-");
    }

    #[test]
    fn lazy_quantifiers_and_char_classes() {
        let greedy = compile_regex(r"<.*>").unwrap();
        assert_eq!(greedy.find("<a><b>"), Some((0, 6)));
        let lazy = compile_regex(r"<.*?>").unwrap();
        assert_eq!(lazy.find("<a><b>"), Some((0, 3)));

        let neg = compile_regex(r"[^a-z\d]+").unwrap();
        assert_eq!(neg.find("abc123---xyz"), Some((6, 9)));
    }

    #[test]
    fn start_anchor_and_literal_prefix_optimizations() {
        let anch_yes = compile_regex(r"^(?:WARN|ERR): (\d+)").unwrap();
        assert!(anch_yes.anchored_start);
        assert!(anch_yes.literal_prefix.is_empty());
        assert!(!anch_yes.is_match("xx WARN: 1"));
        assert_eq!(anch_yes.find_all("WARN: 1 WARN: 2"), vec![(0, 7)]);

        let anch_both = compile_regex(r"^a|^b").unwrap();
        assert!(anch_both.anchored_start);
        let anch_mixed = compile_regex(r"^a|b").unwrap();
        assert!(!anch_mixed.anchored_start);
        assert_eq!(anch_mixed.find("xxxb"), Some((3, 4)));

        let pref = compile_regex(r"ERROR \[code=(\d+)\]").unwrap();
        assert!(!pref.anchored_start);
        assert_eq!(pref.literal_prefix, "ERROR [code=");
        let log = "INFO ok\nWARN skip\nERROR [bad]\nINFO ok\nERROR [code=42] done\n";
        assert!(pref.is_match(log));
        let caps = pref.captures(log).unwrap();
        assert_eq!(caps[1].map(|(s, e)| &log[s..e]), Some("42"));

        let overlap = compile_regex(r"a+b").unwrap();
        assert_eq!(overlap.literal_prefix, "a");
        assert_eq!(overlap.find("xxxaacaaab"), Some((6, 10)));

        let utf8_pref = compile_regex(r"привет-(\d+)").unwrap();
        assert_eq!(utf8_pref.literal_prefix, "привет-");
        assert_eq!(
            utf8_pref.find("мир привет-77!").map(|(s, e)| &"мир привет-77!"[s..e]),
            Some("привет-77")
        );
    }

    #[test]
    fn redos_stress_linear_time() {
        let evil1 = compile_regex(r"(a+)+b").unwrap();
        let evil2 = compile_regex(r"(a|aa)+b").unwrap();
        let n = if cfg!(miri) { 200 } else { 20_000 };
        let input = format!("{}c", "a".repeat(n));
        #[cfg(not(miri))]
        let t0 = std::time::Instant::now();
        assert!(!evil1.is_match(&input));
        assert!(!evil2.is_match(&input));
        assert!(evil1.find(&input).is_none());
        #[cfg(not(miri))]
        {
            let limit_ms: u128 = if cfg!(debug_assertions) { 5_000 } else { 500 };
            assert!(
                t0.elapsed().as_millis() < limit_ms,
                "ReDoS regression: {:?}",
                t0.elapsed()
            );
        }
    }

    #[test]
    fn limits_and_fuzz_parser_and_matcher_never_panic() {
        assert!(compile_regex(&"(".repeat(MAX_NESTING_DEPTH + 2)).is_err());
        assert!(compile_regex("a{999}").is_err());
        assert!(compile_regex("[unclosed").is_err());
        assert!(compile_regex("abc\\").is_err());

        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u8 = || -> u8 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        let alphabet: &[u8] = b"a b0[](){}|*+?.,^$\\dwsn:-!@#";
        let iters = if cfg!(miri) { 25 } else { 500 };
        for _ in 0..iters {
            let plen = (next_u8() as usize) % 48;
            let mut pat = String::with_capacity(plen);
            for _ in 0..plen {
                pat.push(alphabet[(next_u8() as usize) % alphabet.len()] as char);
            }
            if let Ok(re) = compile_regex(&pat) {
                let ilen = (next_u8() as usize) % 64;
                let mut inp = String::with_capacity(ilen);
                for _ in 0..ilen {
                    inp.push(alphabet[(next_u8() as usize) % alphabet.len()] as char);
                }
                let _ = re.is_match(&inp);
                let _ = re.find(&inp);
                let _ = re.find_all(&inp);
                let _ = re.captures(&inp);
                let _ = re.replace_all(&inp, "x");
                let _ = re.split(&inp);
            }
        }
    }
}
