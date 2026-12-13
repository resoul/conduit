use crate::frontend::lexer::Span;
use crate::frontend::types::Type;

pub type TypeBound = (String, Vec<String>);
pub type TypeBounds = Vec<TypeBound>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeExpr {
    Named(String),
    Generic {
        name: String,
        type_args: Vec<TypeExpr>,
    },
    List(Box<TypeExpr>),
    Optional(Box<TypeExpr>),
    Union(Vec<TypeExpr>),
    Tuple(Vec<TypeExpr>),
    Func {
        params: Vec<TypeExpr>,
        return_type: Box<TypeExpr>,
    },
}

impl std::fmt::Display for TypeExpr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TypeExpr::Named(n) => write!(f, "{}", n),
            TypeExpr::Generic { name, type_args } => {
                let args: Vec<String> = type_args.iter().map(ToString::to_string).collect();
                write!(f, "{}<{}>", name, args.join(", "))
            }
            TypeExpr::List(inner) => write!(f, "[{}]", inner),
            TypeExpr::Optional(inner) => write!(f, "{}?", inner),
            TypeExpr::Union(alts) => {
                let parts: Vec<String> = alts.iter().map(ToString::to_string).collect();
                write!(f, "{}", parts.join(" | "))
            }
            TypeExpr::Tuple(elems) => {
                let parts: Vec<String> = elems.iter().map(ToString::to_string).collect();
                write!(f, "({})", parts.join(", "))
            }
            TypeExpr::Func { params, return_type } => {
                let parts: Vec<String> = params.iter().map(ToString::to_string).collect();
                write!(f, "fn({}) -> {}", parts.join(", "), return_type)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    ShiftLeft,
    ShiftRight,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
    Coalesce,
    Range,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NamedArg {
    pub name: String,
    pub value: Expr,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    Int(i64),
    Float(f64),
    String(String),
    Bool(bool),
    Nil,
    Ident(String),
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    List(Vec<Expr>),
    MapLit(Vec<(Expr, Expr)>),
    Tuple(Vec<Expr>),
    Try(Box<Expr>),
    Call {
        callee: Box<Expr>,
        type_args: Vec<TypeExpr>,
        args: Vec<Expr>,
        named_args: Vec<NamedArg>,
    },
    Member {
        target: Box<Expr>,
        field: String,
    },
    OptionalMember {
        target: Box<Expr>,
        field: String,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Closure {
        params: Vec<Param>,
        return_type: Option<TypeExpr>,
        body: Block,
    },
    IfExpr {
        binding: Option<String>,
        condition: Box<Expr>,
        then_block: Block,
        else_block: Block,
    },
    SwitchExpr {
        expr: Box<Expr>,
        cases: Vec<SwitchCase>,
    },
    Spawn(Block),
    Await(Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
    pub ty: Type,
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Self {
        Self {
            kind,
            span,
            ty: Type::Any,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PatternKind {
    Type { name: String, binding: String },
    EnumVariant {
        enum_name: String,
        variant_name: String,
        bindings: Vec<(Option<String>, String)>,
    },
    IntLit(i64),
    StringLit(String),
    BoolLit(bool),
    IntRange {
        start: i64,
        end: i64,
        inclusive: bool,
    },
    Or(Vec<Pattern>),
    Tuple(Vec<Pattern>),
    Nil,
    Wildcard,
    Ident(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pattern {
    pub kind: PatternKind,
    pub span: Span,
}

impl Pattern {
    pub fn new(kind: PatternKind, span: Span) -> Self {
        Self { kind, span }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SwitchCase {
    pub pattern: Pattern,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StmtKind {
    Define {
        name: String,
        value: Expr,
    },
    DestructureDefine {
        pattern: Pattern,
        value: Expr,
    },
    VarDecl {
        name: String,
        ty: Option<TypeExpr>,
        init: Option<Expr>,
    },
    Assign {
        target: Expr,
        op: Option<BinaryOp>,
        value: Expr,
    },
    Return(Option<Expr>),
    If {
        condition: Expr,
        then_block: Block,
        else_block: Option<Block>,
    },
    IfLet {
        name: String,
        value: Expr,
        then_block: Block,
        else_block: Option<Block>,
    },
    Guard {
        condition: Expr,
        else_block: Block,
    },
    GuardLet {
        name: String,
        value: Expr,
        else_block: Block,
    },
    ForIn {
        pattern: Pattern,
        iterable: Expr,
        body: Block,
    },
    While {
        condition: Expr,
        body: Block,
    },
    Switch {
        expr: Expr,
        cases: Vec<SwitchCase>,
    },
    Defer(Block),
    Spawn(Block),
    Break,
    Continue,
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}

impl Stmt {
    pub fn new(kind: StmtKind, span: Span) -> Self {
        Self { kind, span }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldAnnotation {
    pub target: String,
    pub args: Vec<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldDef {
    pub name: String,
    pub ty: TypeExpr,
    pub json_name: Option<String>,
    pub annotations: Vec<FieldAnnotation>,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportSpecifier {
    pub name: String,
    pub alias: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EnumVariantDef {
    pub name: String,
    pub fields: Vec<FieldDef>,
    pub annotations: Vec<FieldAnnotation>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcParamDef {
    pub name: String,
    pub is_stream: bool,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcMethodDef {
    pub name: String,
    pub params: Vec<RpcParamDef>,
    pub ret_stream: bool,
    pub ret_type: Option<TypeExpr>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceDef {
    pub name: String,
    pub methods: Vec<RpcMethodDef>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceMethodSig {
    pub name: String,
    pub has_self: bool,
    pub params: Vec<Param>,
    pub return_type: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ItemKind {
    Func {
        name: String,
        type_params: Vec<String>,
        type_bounds: Vec<(String, Vec<String>)>,
        params: Vec<Param>,
        return_type: Option<TypeExpr>,
        body: Block,
        is_validator: bool,
    },
    Struct {
        name: String,
        type_params: Vec<String>,
        type_bounds: Vec<(String, Vec<String>)>,
        fields: Vec<FieldDef>,
    },
    Interface {
        name: String,
        methods: Vec<InterfaceMethodSig>,
    },
    Impl {
        type_params: Vec<String>,
        type_bounds: Vec<(String, Vec<String>)>,
        interface_name: Option<String>,
        target_type: TypeExpr,
        methods: Vec<Item>,
    },
    TypeAlias {
        name: String,
        target: TypeExpr,
    },
    Const {
        name: String,
        ty: Option<TypeExpr>,
        value: Expr,
    },
    Enum {
        name: String,
        variants: Vec<EnumVariantDef>,
    },
    Error {
        name: String,
        fields: Vec<FieldDef>,
    },
    Import {
        path: String,
        alias: Option<String>,
        names: Vec<ImportSpecifier>,
    },
    ExportList {
        names: Vec<ImportSpecifier>,
    },
    Migration {
        version: i64,
        name: String,
        up: Block,
        down: Block,
    },
    Test {
        name: String,
        fixtures: Vec<String>,
        for_binding: Option<(Pattern, Expr)>,
        body: Block,
    },
    BeforeEach {
        body: Block,
    },
    AfterEach {
        body: Block,
    },
    Fixture {
        name: String,
        return_type: TypeExpr,
        body: Block,
    },
    Query(Box<QuerySpec>),
    Job(Box<JobSpec>),
    Service(ServiceDef),
}

#[derive(Debug, Clone, PartialEq)]
pub struct JobSpec {
    pub name: String,
    pub cron_expr: Option<String>,
    pub interval_ms: Option<u64>,
    pub expr_span: Span,
    pub return_type: Option<TypeExpr>,
    pub body: Block,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QuerySpec {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<TypeExpr>,
    pub model_name: String,
    pub model_span: Span,
    pub select_fields: Vec<(String, Span)>,
    pub where_pred: Option<QueryPredicate>,
    pub order_by: Vec<QueryOrderItem>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub mode: QueryModeAst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryModeAst {
    All,
    First,
    Count,
    Exists,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryWhereOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Like,
    ILike,
    In,
}

#[derive(Debug, Clone, PartialEq)]
pub enum QueryPredicate {
    And(Box<QueryPredicate>, Box<QueryPredicate>),
    Or(Box<QueryPredicate>, Box<QueryPredicate>),
    Cmp {
        field: String,
        field_span: Span,
        op: QueryWhereOp,
        value: Box<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct QueryOrderItem {
    pub field: String,
    pub field_span: Span,
    pub desc: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub kind: ItemKind,
    pub span: Span,
    pub is_exported: bool,
    pub is_imported: bool,
    pub doc: Option<String>,
    pub annotations: Vec<FieldAnnotation>,
    pub source_file: Option<String>,
}

impl Item {
    pub fn new_exported(kind: ItemKind, span: Span, is_exported: bool) -> Self {
        Self {
            kind,
            span,
            is_exported,
            is_imported: false,
            doc: None,
            annotations: Vec::new(),
            source_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub items: Vec<Item>,
}
