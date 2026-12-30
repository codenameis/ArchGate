use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnSpan {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_pub: bool,
    pub is_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModDecl {
    pub name: String,
    pub path_attr: Option<String>,
    pub is_cfg_test: bool,
    pub is_inline: bool,
    pub children: Vec<ModDecl>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseGlobKind {
    None,
    NonPrelude,
    Prelude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseEdge {
    pub root_segment: String,
    pub segments: Vec<String>,
    pub glob_kind: UseGlobKind,
    pub in_test_context: bool,
    #[serde(default)]
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeMutSummary {
    pub type_name: String,
    pub mut_self_methods: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestrictedPubSymbol {
    pub name: String,
    pub scope: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubStructField {
    pub struct_name: String,
    pub field_name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CharBoundaryFnFact {
    #[serde(default)]
    pub inline_mod: Vec<String>,
    pub owner_type: Option<String>,
    pub name: String,
    pub str_param_idx: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub rule_id: String,
    pub line: usize,
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subkind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperShatteringMetric {
    pub fn_name: String,
    pub parent_fn: String,
    pub body_lines: usize,
    pub param_count: usize,
    pub chained_in_parent: bool,
    pub excessive_params: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnTypeKind {
    #[default]
    Other,
    Vec,
    String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCallFact {
    pub segments: Vec<String>,
    pub is_self_method: bool,
    pub unconditional: bool,
    pub line: usize,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsWriteCallFact {
    pub target: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnusedParamFact {
    pub name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationEventFact {
    pub line: usize,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FnMutProfile {
    pub has_cfg_attr: bool,
    pub has_mut_self: bool,
    #[serde(default)]
    pub mut_param_indices: Vec<usize>,
    #[serde(default)]
    pub mut_events: Vec<MutationEventFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileContentKind {
    #[default]
    EmptyOrTestOnly,
    HasProdItems,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfReceiverKind {
    #[default]
    None,
    Ref,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FnEffectsFact {
    pub returns_result: bool,
    pub calls_borrow_mut: bool,
    #[serde(default)]
    pub self_receiver: SelfReceiverKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProdFnFact {
    pub name: String,
    pub owner_type: Option<String>,
    pub line: usize,
    pub is_pub: bool,
    pub is_trait_impl: bool,
    pub params: Vec<String>,
    pub direct_calls: Vec<DirectCallFact>,
    pub direct_fs_writes: Vec<FsWriteCallFact>,
    pub return_kind: ReturnTypeKind,
    pub unused_underscore_params: Vec<UnusedParamFact>,
    #[serde(default)]
    pub mut_profile: FnMutProfile,
    #[serde(default)]
    pub effects: FnEffectsFact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProdItemKindFact {
    pub name: String,
    pub is_trait: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReexportEntry {
    pub alias: String,
    pub segments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnderscoreUseFact {
    pub segments: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestOnlyImportFact {
    pub symbol: String,
    pub line: usize,
    pub is_late_use: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsafeDocStatus {
    #[default]
    Missing,
    SafetyComment,
    SafetyDocHeader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeUsageFact {
    pub kind: String,
    pub line: usize,
    #[serde(default)]
    pub span_start: usize,
    #[serde(default)]
    pub span_end: usize,
    pub symbol: String,
    #[serde(default)]
    pub doc_status: UnsafeDocStatus,
    #[serde(default)]
    pub is_pub: bool,
    #[serde(default)]
    pub unsafe_op_count: usize,
    #[serde(default)]
    pub direct_unsafe_ops: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeSurfaceFact {
    pub kind: String,
    pub line: usize,
    pub symbol: String,
    pub has_safety_doc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TupleSmuggleFact {
    pub symbol: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadSilencerFact {
    pub kind: String,
    pub symbol: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralExpectFact {
    pub lint: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SansIoFact {
    pub target: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestAstLockFact {
    pub target: String,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryWrapperKind {
    ArcMutex,
    ArcRwLock,
    BoxDynTrait,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubApiTypeRef {
    pub item_name: String,
    pub item_kind: String,
    pub type_segments: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubBoundaryWrapperFact {
    pub item_name: String,
    pub kind: BoundaryWrapperKind,
    pub detail: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubPassThroughFact {
    pub fn_name: String,
    pub owner_type: Option<String>,
    pub callee: String,
    pub param_count: usize,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubTemporalChainFact {
    pub carrier_type: String,
    pub stage_fns: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessorFacadeFact {
    pub struct_name: String,
    pub trivial_accessor_count: usize,
    pub total_inherent_methods: usize,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutQueryFact {
    pub owner_type: String,
    pub fn_name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocalAstSummary {
    pub prod_lines: usize,
    pub total_lines: usize,
    pub mod_decls: Vec<ModDecl>,
    pub use_edges: Vec<UseEdge>,
    pub has_path_mod: bool,
    pub path_mod_lines: Vec<usize>,
    pub fn_spans: Vec<FnSpan>,
    pub type_mut_summaries: Vec<TypeMutSummary>,
    pub restricted_pub_symbols: Vec<RestrictedPubSymbol>,
    pub pub_struct_pub_fields: Vec<PubStructField>,
    pub inactive_cfg_idents: BTreeSet<String>,
    pub rule_violations: Vec<RuleViolation>,
    pub helper_shattering: Vec<HelperShatteringMetric>,
    #[serde(default)]
    pub prod_fns: Vec<ProdFnFact>,
    #[serde(default)]
    pub prod_item_kinds: Vec<ProdItemKindFact>,
    #[serde(default)]
    pub reexport_edges: Vec<ReexportEntry>,
    #[serde(default)]
    pub local_use_bindings: Vec<ReexportEntry>,
    #[serde(default)]
    pub underscore_uses: Vec<UnderscoreUseFact>,
    #[serde(default)]
    pub test_only_imports: Vec<TestOnlyImportFact>,
    #[serde(default)]
    pub security_lexer_line: Option<usize>,
    #[serde(default)]
    pub has_metamorphic_matrix_test: bool,
    #[serde(default)]
    pub test_imported_modules: Vec<(String, String)>,
    #[serde(default)]
    pub unsafe_usages: Vec<UnsafeUsageFact>,
    #[serde(default)]
    pub unsafe_surfaces: Vec<UnsafeSurfaceFact>,
    #[serde(default)]
    pub documented_expect_unsafe_lines: BTreeSet<usize>,
    #[serde(default)]
    pub content_kind: FileContentKind,
    #[serde(default)]
    pub tuple_smuggles: Vec<TupleSmuggleFact>,
    #[serde(default)]
    pub dead_silencers: Vec<DeadSilencerFact>,
    #[serde(default)]
    pub structural_expects: Vec<StructuralExpectFact>,
    #[serde(default)]
    pub sans_io_calls: Vec<SansIoFact>,
    #[serde(default)]
    pub short_duration_consts: BTreeMap<String, String>,
    #[serde(default)]
    pub char_boundary_fns: Vec<CharBoundaryFnFact>,
    #[serde(default)]
    pub test_ast_locks: Vec<TestAstLockFact>,
    #[serde(default)]
    pub pub_api_type_refs: Vec<PubApiTypeRef>,
    #[serde(default)]
    pub pub_boundary_wrappers: Vec<PubBoundaryWrapperFact>,
    #[serde(default)]
    pub pub_pass_throughs: Vec<PubPassThroughFact>,
    #[serde(default)]
    pub pub_temporal_chains: Vec<PubTemporalChainFact>,
    #[serde(default)]
    pub accessor_facades: Vec<AccessorFacadeFact>,
    #[serde(default)]
    pub mut_query_methods: Vec<MutQueryFact>,
}

impl LocalAstSummary {
    #[must_use]
    pub fn is_standalone_allowed_unsafe_expect(
        &self,
        policy_mode: crate::policy::PolicyMode,
        violation: &RuleViolation,
    ) -> bool {
        policy_mode == crate::policy::PolicyMode::ZeroConfig
            && violation.rule_id == "IRONCLAD-003"
            && violation.subkind == "expect:unsafe_code"
            && self
                .documented_expect_unsafe_lines
                .contains(&violation.line)
    }
}

pub(super) const DIRECT_FS_WRITE_FNS: [&str; 8] = [
    "write",
    "rename",
    "remove_file",
    "remove_dir",
    "remove_dir_all",
    "copy",
    "create_dir",
    "create_dir_all",
];

pub(super) const BANNED_EXPECT_LINTS: [&str; 40] = [
    "warnings",
    "clippy::all",
    "clippy::perf",
    "clippy::complexity",
    "clippy::restriction",
    "clippy::suspicious",
    "clippy::correctness",
    "clippy::nursery",
    "clippy::cargo",
    "clippy::too_many_lines",
    "clippy::cognitive_complexity",
    "unsafe_code",
    "unsafe_op_in_unsafe_fn",
    "unused_must_use",
    "unfulfilled_lint_expectations",
    "unreachable_pub",
    "let_underscore_drop",
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::dbg_macro",
    "clippy::indexing_slicing",
    "clippy::let_underscore_must_use",
    "clippy::underscore_drop",
    "clippy::map_err_ignore",
    "clippy::allow_attributes",
    "clippy::allow_attributes_without_reason",
    "clippy::items_after_test_module",
    "clippy::print_stdout",
    "clippy::print_stderr",
    "clippy::disallowed_methods",
    "clippy::disallowed_types",
    "clippy::unreachable",
    "clippy::unwrap_in_result",
    "clippy::panic_in_result_fn",
    "clippy::get_unwrap",
    "clippy::fn_params_excessive_bools",
    "clippy::struct_excessive_bools",
];

pub(super) fn sans_io_target_for_segments(
    refs: &[&str],
    allow_module_prefix: bool,
) -> Option<String> {
    match refs {
        ["std", m @ ("fs" | "net" | "process"), rest @ ..]
            if allow_module_prefix || !rest.is_empty() =>
        {
            Some(if rest.is_empty() {
                format!("std::{m}")
            } else {
                format!("std::{m}::{}", rest.join("::"))
            })
        }
        [
            "std",
            "env",
            f @ ("var" | "var_os" | "vars" | "current_dir" | "current_exe"),
        ] => Some(format!("std::env::{f}")),
        ["std", "env"] | ["std", "env", "self"] if allow_module_prefix => {
            Some("std::env".to_owned())
        }
        ["std", "thread", f @ ("spawn" | "sleep")] => Some(format!("std::thread::{f}")),
        ["std", "thread"] | ["std", "thread", "self"] if allow_module_prefix => {
            Some("std::thread".to_owned())
        }
        ["std", "time", t @ ("Instant" | "SystemTime"), "now"] => {
            Some(format!("std::time::{t}::now"))
        }
        ["std", "time", t @ ("Instant" | "SystemTime")] if allow_module_prefix => {
            Some(format!("std::time::{t}"))
        }
        ["std", "time"] | ["std", "time", "self"] if allow_module_prefix => {
            Some("std::time".to_owned())
        }
        ["tokio", m @ ("fs" | "net" | "process"), ..] => Some(format!("tokio::{m}")),
        ["tokio", "spawn"] => Some("tokio::spawn".to_owned()),
        _ => None,
    }
}
