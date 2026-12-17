use std::collections::BTreeSet;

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
