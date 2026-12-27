mod lookup;
mod symbol_paths;

use std::path::PathBuf;
use std::process::Command;

use prost::Message;
use syn::visit::{self, Visit};
use syn::{FnArg, ImplItemFn, Type, TypePath, TypeReference};
use tempfile::TempDir;
use thiserror::Error;

use crate::workspace::{WorkspacePaths, normalize_rel_path};

pub use crate::policy::{NetworkMode as ScipNetworkMode, ToolStrictness as ScipToolStrictness};
pub use lookup::{
    ScipSymbolLookup, ScipTruncateType, classify_scip_use_target_is_trait,
    resolve_scip_truncate_receiver,
};

const SYMBOL_ROLE_DEFINITION: i32 = 0x1;
const REL_REFERENCE: u8 = 0b0001;
const REL_IMPLEMENTATION: u8 = 0b0010;
const REL_TYPE_DEFINITION: u8 = 0b0100;
const REL_DEFINITION: u8 = 0b1000;

#[derive(Debug, Error)]
pub enum ScipError {
    #[error("SCIP I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to decode SCIP protobuf: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error(
        "rust-analyzer SCIP indexer is required (`--scip on` / `--strict-tools`) but unavailable"
    )]
    MissingRustAnalyzer,
    #[error("rust-analyzer scip failed (status {status:?}): {stderr}")]
    IndexerFailed { status: Option<i32>, stderr: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScipMode {
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScipRunOptions {
    pub mode: ScipMode,
    pub strict_tools: ScipToolStrictness,
    pub network: ScipNetworkMode,
}

impl Default for ScipRunOptions {
    fn default() -> Self {
        Self {
            mode: ScipMode::Auto,
            strict_tools: ScipToolStrictness::Lenient,
            network: ScipNetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScipStatus {
    Loaded(ScipIndex),
    SkippedNoScip { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScipSymbolKey {
    Global(String),
    Local { file: String, symbol: String },
}

impl ScipSymbolKey {
    #[must_use]
    pub fn from_raw(file: &str, raw_symbol: &str) -> Self {
        let norm_file = normalize_rel_path(file);
        if raw_symbol.starts_with("local ") {
            Self::Local {
                file: norm_file,
                symbol: raw_symbol.to_owned(),
            }
        } else {
            Self::Global(raw_symbol.to_owned())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScipRange {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipRelationship {
    pub target_symbol: ScipSymbolKey,
    roles: u8,
}

impl ScipRelationship {
    #[must_use]
    pub const fn is_reference(&self) -> bool {
        self.roles & REL_REFERENCE != 0
    }

    #[must_use]
    pub const fn is_implementation(&self) -> bool {
        self.roles & REL_IMPLEMENTATION != 0
    }

    #[must_use]
    pub const fn is_type_definition(&self) -> bool {
        self.roles & REL_TYPE_DEFINITION != 0
    }

    #[must_use]
    pub const fn is_definition(&self) -> bool {
        self.roles & REL_DEFINITION != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipOccurrence {
    pub range: Option<ScipRange>,
    pub enclosing_range: Option<ScipRange>,
    pub symbol: ScipSymbolKey,
    pub symbol_roles: i32,
}

impl ScipOccurrence {
    #[must_use]
    pub const fn is_definition(&self) -> bool {
        self.symbol_roles & SYMBOL_ROLE_DEFINITION != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipSymbolInfo {
    pub key: ScipSymbolKey,
    pub display_name: String,
    pub kind: i32,
    pub documentation: Vec<String>,
    pub signature_text: Option<String>,
    pub receiver_access: Option<ReceiverAccess>,
    pub enclosing_symbol: Option<ScipSymbolKey>,
    pub relationships: Vec<ScipRelationship>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipDocument {
    pub relative_path: String,
    pub language: String,
    pub occurrences: Vec<ScipOccurrence>,
    pub symbols: Vec<ScipSymbolInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScipIndex {
    pub project_root: String,
    pub documents: Vec<ScipDocument>,
    pub external_symbols: Vec<ScipSymbolInfo>,
}

pub fn run_rust_analyzer_scip(
    paths: &WorkspacePaths,
    opts: &ScipRunOptions,
) -> Result<ScipStatus, ScipError> {
    if opts.mode == ScipMode::Off {
        return Ok(ScipStatus::SkippedNoScip {
            reason: "disabled via --scip off".to_owned(),
        });
    }

    if !probe_rust_analyzer(paths) {
        if opts.mode == ScipMode::On || opts.strict_tools == ScipToolStrictness::Strict {
            return Err(ScipError::MissingRustAnalyzer);
        }
        return Ok(ScipStatus::SkippedNoScip {
            reason: "rust-analyzer not available".to_owned(),
        });
    }

    let tmp = TempDir::new().map_err(|source| ScipError::Io {
        path: paths.root.clone(),
        source,
    })?;
    let scip_out_path = tmp.path().join("index.scip");

    let mut cmd = Command::new("rust-analyzer");
    cmd.arg("scip")
        .arg(".")
        .arg("--output")
        .arg(&scip_out_path)
        .current_dir(&paths.root);
    if opts.network == ScipNetworkMode::Offline {
        cmd.env("CARGO_NET_OFFLINE", "true");
    }

    let out = cmd.output().map_err(|source| ScipError::Io {
        path: paths.root.clone(),
        source,
    })?;
    if !out.status.success() {
        return Err(ScipError::IndexerFailed {
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }

    let bytes = std::fs::read(&scip_out_path).map_err(|source| ScipError::Io {
        path: scip_out_path,
        source,
    })?;
    let index = decode_scip_bytes(&bytes)?;
    Ok(ScipStatus::Loaded(index))
}

#[must_use]
pub fn probe_rust_analyzer(paths: &WorkspacePaths) -> bool {
    Command::new("rust-analyzer")
        .arg("--version")
        .current_dir(&paths.root)
        .output()
        .is_ok_and(|o| o.status.success())
}

pub fn decode_scip_bytes(bytes: &[u8]) -> Result<ScipIndex, ScipError> {
    let raw = RawIndex::decode(bytes)?;
    let project_root = raw.metadata.map_or_default(|m| m.project_root);
    let documents = raw.documents.into_iter().map(normalize_document).collect();
    let external_symbols = raw
        .external_symbols
        .into_iter()
        .map(|sym| normalize_symbol("", sym))
        .collect();

    Ok(ScipIndex {
        project_root,
        documents,
        external_symbols,
    })
}

fn normalize_document(doc: RawDocument) -> ScipDocument {
    let relative_path = normalize_rel_path(&doc.relative_path);
    let occurrences = doc
        .occurrences
        .into_iter()
        .map(|occ| normalize_occurrence(&relative_path, &occ))
        .collect();
    let symbols = doc
        .symbols
        .into_iter()
        .map(|sym| normalize_symbol(&relative_path, sym))
        .collect();
    ScipDocument {
        relative_path,
        language: doc.language,
        occurrences,
        symbols,
    }
}

fn normalize_occurrence(file: &str, occ: &RawOccurrence) -> ScipOccurrence {
    ScipOccurrence {
        range: decode_range(&occ.range),
        enclosing_range: decode_range(&occ.enclosing_range),
        symbol: ScipSymbolKey::from_raw(file, &occ.symbol),
        symbol_roles: occ.symbol_roles,
    }
}

fn normalize_symbol(file: &str, sym: RawSymbolInformation) -> ScipSymbolInfo {
    let signature_text = sym.signature_documentation.map(|d| d.text);
    let receiver_access = signature_text.as_deref().and_then(parse_receiver_access);
    let enclosing_symbol = (!sym.enclosing_symbol.is_empty())
        .then(|| ScipSymbolKey::from_raw(file, &sym.enclosing_symbol));
    let relationships = sym
        .relationships
        .into_iter()
        .map(|rel| normalize_relationship(file, &rel))
        .collect();

    ScipSymbolInfo {
        key: ScipSymbolKey::from_raw(file, &sym.symbol),
        display_name: sym.display_name,
        kind: sym.kind,
        documentation: sym.documentation,
        signature_text,
        receiver_access,
        enclosing_symbol,
        relationships,
    }
}

fn normalize_relationship(file: &str, rel: &RawRelationship) -> ScipRelationship {
    let mut roles = 0u8;
    if rel.is_reference != 0 {
        roles |= REL_REFERENCE;
    }
    if rel.is_implementation != 0 {
        roles |= REL_IMPLEMENTATION;
    }
    if rel.is_type_definition != 0 {
        roles |= REL_TYPE_DEFINITION;
    }
    if rel.is_definition != 0 {
        roles |= REL_DEFINITION;
    }
    ScipRelationship {
        target_symbol: ScipSymbolKey::from_raw(file, &rel.symbol),
        roles,
    }
}

fn decode_range(raw: &[i32]) -> Option<ScipRange> {
    let sl = raw.first().copied().and_then(to_zero_based)?;
    let sc = raw.get(1).copied().and_then(to_zero_based)?;
    match raw.len() {
        3 => {
            let ec = raw.get(2).copied().and_then(to_zero_based)?;
            Some(ScipRange {
                start_line: sl + 1,
                start_col: sc,
                end_line: sl + 1,
                end_col: ec,
            })
        }
        4 => {
            let el = raw.get(2).copied().and_then(to_zero_based)?;
            let ec = raw.get(3).copied().and_then(to_zero_based)?;
            Some(ScipRange {
                start_line: sl + 1,
                start_col: sc,
                end_line: el + 1,
                end_col: ec,
            })
        }
        _ => None,
    }
}

fn to_zero_based(val: i32) -> Option<usize> {
    u32::try_from(val)
        .ok()
        .and_then(|u| usize::try_from(u).ok())
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverAccess {
    Write,
    Read,
    ConsumingWrite,
}

const FLAG_MUT_REF: u8 = 0b001;
const FLAG_SHARED_REF: u8 = 0b010;
const FLAG_SHARED_PTR: u8 = 0b100;

struct ReceiverTypeVisitor {
    flags: u8,
}

impl<'ast> Visit<'ast> for ReceiverTypeVisitor {
    fn visit_type_reference(&mut self, node: &'ast TypeReference) {
        if node.mutability.is_some() {
            self.flags |= FLAG_MUT_REF;
        } else {
            self.flags |= FLAG_SHARED_REF;
        }
        visit::visit_type_reference(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        if let Some(last) = node.path.segments.last() {
            let ident = last.ident.to_string();
            if matches!(ident.as_str(), "Arc" | "Rc" | "Weak") {
                self.flags |= FLAG_SHARED_PTR;
            }
        }
        visit::visit_type_path(self, node);
    }
}

#[must_use]
pub fn parse_receiver_access(signature_text: &str) -> Option<ReceiverAccess> {
    let fn_header = strip_leading_context_lines(signature_text);
    let trimmed = fn_header.trim_end().trim_end_matches(';').trim_end();
    if trimmed.is_empty() {
        return None;
    }

    let synthetic = if trimmed.ends_with('}') {
        trimmed.to_owned()
    } else {
        format!("{trimmed} {{}}")
    };
    let parsed: ImplItemFn = syn::parse_str(&synthetic).ok()?;
    let first_arg = parsed.sig.inputs.first()?;
    let FnArg::Receiver(receiver) = first_arg else {
        return None;
    };

    Some(classify_receiver_type(&receiver.ty))
}

fn classify_receiver_type(ty: &Type) -> ReceiverAccess {
    let mut visitor = ReceiverTypeVisitor { flags: 0 };
    visitor.visit_type(ty);
    if visitor.flags & FLAG_MUT_REF != 0 {
        ReceiverAccess::Write
    } else if visitor.flags & FLAG_SHARED_REF != 0 || visitor.flags & FLAG_SHARED_PTR != 0 {
        ReceiverAccess::Read
    } else {
        ReceiverAccess::ConsumingWrite
    }
}

fn strip_leading_context_lines(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut start_idx = 0usize;

    while let Some(line) = lines.get(start_idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_leading_container_line(trimmed) {
            start_idx += 1;
        } else {
            break;
        }
    }

    lines.get(start_idx..).unwrap_or(&[]).join("\n")
}

fn is_leading_container_line(trimmed: &str) -> bool {
    const CONTAINER_PREFIXES: [&str; 14] = [
        "impl ",
        "impl<",
        "unsafe impl ",
        "unsafe impl<",
        "trait ",
        "pub trait ",
        "unsafe trait ",
        "mod ",
        "pub mod ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "type ",
    ];
    if trimmed.starts_with("#[") || has_fn_signature_start(trimmed) {
        return false;
    }
    if CONTAINER_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    !contains_word_fn(trimmed)
}

fn has_fn_signature_start(trimmed: &str) -> bool {
    trimmed.starts_with("fn ")
        || (trimmed.starts_with("pub")
            || trimmed.starts_with("async ")
            || trimmed.starts_with("unsafe ")
            || trimmed.starts_with("const ")
            || trimmed.starts_with("extern "))
            && contains_word_fn(trimmed)
}

fn contains_word_fn(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == "fn")
}

#[cfg(test)]
mod tests {
    use super::{ScipSymbolKey, decode_range};

    #[test]
    fn scip_range_and_local_symbol_key_work() {
        let three = decode_range(&[0, 4, 9]).unwrap();
        assert_eq!(three.start_line, 1);
        assert_eq!(three.end_line, 1);
        assert_eq!(three.end_col, 9);

        let four = decode_range(&[2, 1, 5, 8]).unwrap();
        assert_eq!(four.start_line, 3);
        assert_eq!(four.end_line, 6);

        let local_a = ScipSymbolKey::from_raw(r"src\a.rs", "local 0");
        let local_b = ScipSymbolKey::from_raw("src/b.rs", "local 0");
        assert_ne!(local_a, local_b);
    }
}
