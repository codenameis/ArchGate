#[derive(Clone, PartialEq, prost::Message)]
pub struct RawIndex {
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<RawMetadata>,
    #[prost(message, repeated, tag = "2")]
    pub documents: Vec<RawDocument>,
    #[prost(message, repeated, tag = "3")]
    pub external_symbols: Vec<RawSymbolInformation>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawMetadata {
    #[prost(int32, tag = "1")]
    pub version: i32,
    #[prost(message, optional, tag = "2")]
    pub tool_info: Option<RawToolInfo>,
    #[prost(string, tag = "3")]
    pub project_root: String,
    #[prost(int32, tag = "4")]
    pub text_document_encoding: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawToolInfo {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(string, repeated, tag = "3")]
    pub arguments: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawDocument {
    #[prost(string, tag = "4")]
    pub language: String,
    #[prost(string, tag = "1")]
    pub relative_path: String,
    #[prost(message, repeated, tag = "2")]
    pub occurrences: Vec<RawOccurrence>,
    #[prost(message, repeated, tag = "3")]
    pub symbols: Vec<RawSymbolInformation>,
    #[prost(string, tag = "5")]
    pub text: String,
    #[prost(int32, tag = "6")]
    pub position_encoding: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawOccurrence {
    #[prost(int32, repeated, tag = "1")]
    pub range: Vec<i32>,
    #[prost(string, tag = "2")]
    pub symbol: String,
    #[prost(int32, tag = "3")]
    pub symbol_roles: i32,
    #[prost(int32, repeated, tag = "7")]
    pub enclosing_range: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawSymbolInformation {
    #[prost(string, tag = "1")]
    pub symbol: String,
    // Tag 2 intentionally omitted to match official scip.proto numbering.
    #[prost(string, repeated, tag = "3")]
    pub documentation: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    pub relationships: Vec<RawRelationship>,
    #[prost(int32, tag = "5")]
    pub kind: i32,
    #[prost(string, tag = "6")]
    pub display_name: String,
    #[prost(message, optional, boxed, tag = "7")]
    pub signature_documentation: Option<Box<RawDocument>>,
    #[prost(string, tag = "8")]
    pub enclosing_symbol: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RawRelationship {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(uint32, tag = "2")]
    pub is_reference: u32,
    #[prost(uint32, tag = "3")]
    pub is_implementation: u32,
    #[prost(uint32, tag = "4")]
    pub is_type_definition: u32,
    #[prost(uint32, tag = "5")]
    pub is_definition: u32,
}
