#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMode {
    Unary,
    ServerStream,
    ClientStream,
    Bidi,
}

impl RpcMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unary => "unary",
            Self::ServerStream => "server",
            Self::ClientStream => "client",
            Self::Bidi => "bidi",
        }
    }

    pub fn req_is_stream(self) -> bool {
        matches!(self, Self::ClientStream | Self::Bidi)
    }

    pub fn resp_is_stream(self) -> bool {
        matches!(self, Self::ServerStream | Self::Bidi)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoScalarKind {
    Int64,
    Double,
    Bool,
    String,
    Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoMapKey {
    String,
    Int64,
    Bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoFieldType {
    Scalar(ProtoScalarKind),
    Message(u32),
    Enum(u32),
    Oneof(u32),
    List(Box<ProtoFieldType>),
    Map {
        key: ProtoMapKey,
        value: Box<ProtoFieldType>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoField {
    pub name: String,
    pub tag: u32,
    pub optional: bool,
    pub ty: ProtoFieldType,
    pub slot_idx: u16,
    pub is_scalar_slot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoMessage {
    pub name: String,
    pub schema_id: u32,
    pub scalar_len: u16,
    pub obj_len: u16,
    pub fields: Vec<ProtoField>,
    pub reserved_tags: Vec<(u32, u32)>,
    pub reserved_names: Vec<String>,
    pub is_wrapper: bool,
    pub is_empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoEnumVariant {
    pub name: String,
    pub tag: i32,
    pub vm_variant_idx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoUnitEnum {
    pub name: String,
    pub variants: Vec<ProtoEnumVariant>,
    pub reserved_tags: Vec<(u32, u32)>,
    pub reserved_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoOneofCase {
    pub field_name: String,
    pub variant_name: String,
    pub tag: u32,
    pub schema_id: u32,
    pub message_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoOneof {
    pub name: String,
    pub field_name: String,
    pub cases: Vec<ProtoOneofCase>,
    pub reserved_tags: Vec<(u32, u32)>,
    pub reserved_names: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtoSchema {
    pub messages: Vec<ProtoMessage>,
    pub enums: Vec<ProtoUnitEnum>,
    pub oneofs: Vec<ProtoOneof>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcMethodPlan {
    pub name: String,
    pub full_path: String,
    pub func_id: u32,
    pub mode: RpcMode,
    pub req_msg_id: u32,
    pub resp_msg_id: u32,
    pub has_ctx: bool,
    pub req_type_name: String,
    pub resp_type_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcServicePlan {
    pub name: String,
    pub package: String,
    pub methods: Vec<GrpcMethodPlan>,
    pub schema: ProtoSchema,
    /// Mapping `(error_struct_schema_id, canonical_grpc_status_code)`.
    pub error_statuses: Vec<(u32, i32)>,
}

impl GrpcServicePlan {
    pub fn find_method(&self, full_path: &str) -> Option<&GrpcMethodPlan> {
        self.methods.iter().find(|m| m.full_path == full_path)
    }
}
