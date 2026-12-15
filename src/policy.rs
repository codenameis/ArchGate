pub mod baseline;
pub mod cargo_lock;
pub mod pre_edit;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use baseline::{
    AuditBaselineSection, BASELINE_VERSION, BaselineDoc, boundary_cycle_key, boundary_key,
};
pub use cargo_lock::{
    BANNED_FILENAMES, CargoLockError, ProtectedPathKind, RUNTIME_ARTIFACTS, check_cargo_toml_lock,
    classify_protected_path, is_banned_filename, is_child_super_target, is_protected_path,
    is_runtime_artifact, is_same_component_pair,
};
pub use pre_edit::{PreEditError, ReconstructedEdit, extract_payload_path, reconstruct_pre_edit};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("explicit boundaries config file not found: {0}")]
    MissingExplicitConfig(PathBuf),
    #[error("failed to read boundaries config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid boundaries.toml schema: {0}")]
    InvalidBoundariesToml(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    #[default]
    Explicit,
    ZeroConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneProfile {
    Application,
    AppShell,
    DomainModel,
}

const fn default_true() -> bool {
    true
}

fn default_receipt_extra_globs() -> Vec<String> {
    vec!["templates/**".to_owned()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneConfig {
    pub name: String,
    pub profile: ZoneProfile,
    pub modules: Vec<String>,
    #[serde(default)]
    pub allow_depends_on: Vec<String>,
    #[serde(default)]
    pub forbid_crates: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_intra_zone: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundariesPolicy {
    #[serde(default)]
    pub policy_mode: PolicyMode,
    #[serde(default = "default_true")]
    pub allow_prelude_glob: bool,
    #[serde(default = "default_receipt_extra_globs")]
    pub receipt_extra_globs: Vec<String>,
    #[serde(default)]
    pub zones: Vec<ZoneConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTargetSummary {
    pub name: String,
    pub has_lib_or_proc_macro: bool,
}

pub fn parse_boundaries_toml(raw: &str) -> Result<BoundariesPolicy, PolicyError> {
    let mut policy: BoundariesPolicy = toml::from_str(raw)?;
    policy.policy_mode = PolicyMode::Explicit;
    Ok(policy)
}

#[must_use]
pub fn synthesize_zero_config(packages: &[PackageTargetSummary]) -> BoundariesPolicy {
    let zones = packages
        .iter()
        .map(|pkg| ZoneConfig {
            name: pkg.name.clone(),
            profile: if pkg.has_lib_or_proc_macro {
                ZoneProfile::Application
            } else {
                ZoneProfile::AppShell
            },
            modules: vec![pkg.name.clone()],
            allow_depends_on: Vec::new(),
            forbid_crates: Vec::new(),
            allow_intra_zone: true,
        })
        .collect();
    BoundariesPolicy {
        policy_mode: PolicyMode::ZeroConfig,
        allow_prelude_glob: true,
        receipt_extra_globs: default_receipt_extra_globs(),
        zones,
    }
}

pub fn load_or_synthesize_policy(
    explicit_config: Option<&Path>,
    default_boundaries_path: &Path,
    packages: &[PackageTargetSummary],
) -> Result<BoundariesPolicy, PolicyError> {
    if let Some(config_path) = explicit_config {
        if !config_path.is_file() {
            return Err(PolicyError::MissingExplicitConfig(
                config_path.to_path_buf(),
            ));
        }
        let raw = std::fs::read_to_string(config_path).map_err(|source| PolicyError::Io {
            path: config_path.to_path_buf(),
            source,
        })?;
        return parse_boundaries_toml(&raw);
    }

    if default_boundaries_path.is_file() {
        let raw =
            std::fs::read_to_string(default_boundaries_path).map_err(|source| PolicyError::Io {
                path: default_boundaries_path.to_path_buf(),
                source,
            })?;
        return parse_boundaries_toml(&raw);
    }

    Ok(synthesize_zero_config(packages))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub message: String,
    #[serde(skip)]
    pub baseline_key: Option<String>,
}

#[must_use]
pub fn build_boundary_counts(diagnostics: &[Diagnostic]) -> BTreeMap<String, usize> {
    baseline::build_boundary_counts(diagnostics.iter().map(|d| d.baseline_key.as_deref()))
}

#[must_use]
pub fn filter_boundary_violations(
    doc: &BaselineDoc,
    diagnostics: Vec<Diagnostic>,
) -> Vec<Diagnostic> {
    let mut seen = BTreeMap::new();
    diagnostics
        .into_iter()
        .filter(|diag| !doc.allows_next(diag.baseline_key.as_deref(), &mut seen))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeContract {
    pub head_oid: String,
    pub allowed_files: Vec<String>,
}

#[must_use]
pub fn normalize_contract_entry(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_owned();
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub policy_mode: PolicyMode,
    pub head_oid: String,
    pub tree_sha256: String,
    pub diagnostics: Vec<Diagnostic>,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedReceipt {
    pub head_oid: String,
    pub tree_sha256: String,
    pub policy_mode: PolicyMode,
    pub passed_checks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StopState {
    pub consecutive_failures: u32,
    pub last_head_oid: String,
    pub last_tree_sha256: String,
    #[serde(default)]
    pub last_failed_rule: String,
    pub escalated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Prod,
    Test,
    Unlinked,
}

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
    pub mut_field_accesses: BTreeSet<String>,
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
}

#[cfg(test)]
mod tests {
    use super::{
        PackageTargetSummary, PolicyMode, ZoneProfile, parse_boundaries_toml,
        synthesize_zero_config,
    };

    #[test]
    fn parse_boundaries_toml_sets_explicit_mode_and_defaults() {
        let raw = r#"
[[zones]]
name = "core"
profile = "application"
modules = ["policy"]
"#;
        let parsed = parse_boundaries_toml(raw).unwrap();
        assert_eq!(parsed.policy_mode, PolicyMode::Explicit);
        assert!(parsed.allow_prelude_glob);
        assert_eq!(parsed.receipt_extra_globs, vec!["templates/**"]);
        assert!(parsed.zones[0].allow_intra_zone);
    }

    #[test]
    fn synthesize_zero_config_maps_lib_and_bin_profiles() {
        let policy = synthesize_zero_config(&[
            PackageTargetSummary {
                name: "lib_a".to_owned(),
                has_lib_or_proc_macro: true,
            },
            PackageTargetSummary {
                name: "bin_b".to_owned(),
                has_lib_or_proc_macro: false,
            },
        ]);
        assert_eq!(policy.policy_mode, PolicyMode::ZeroConfig);
        assert_eq!(policy.zones[0].profile, ZoneProfile::Application);
        assert_eq!(policy.zones[1].profile, ZoneProfile::AppShell);
    }
}
