mod baseline;
mod cargo_lock;
mod governance;
mod rattle_config;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

pub use baseline::{
    AuditBaselineSection, BASELINE_VERSION, BaselineDoc, boundary_cycle_key, boundary_key,
};
pub use cargo_lock::{
    BANNED_FILENAMES, CargoLockError, ProtectedPathKind, RUNTIME_ARTIFACTS, check_cargo_toml_lock,
    classify_protected_path, is_banned_filename, is_banned_filename_for_policy,
    is_banned_module_stem, is_protected_path, is_runtime_artifact,
};
pub use governance::{
    DecisionConfig, WaiverConfig, ZoneGovernance, ZoneLockMode, apply_policy_waivers,
    diagnostic_subkind, format_zone_why, is_waiver_expired, today_ymd_utc, waiver_matches,
    waiver_matches_diagnostic, waiver_matches_target,
};
pub use rattle_config::{
    ClippyForceCfg, CohesionCfg, DEFAULT_FAIL_LOG, DEFAULT_GPT_OSS_MODEL_FILENAME,
    DEFAULT_LOCK_FILE, DEFAULT_MODEL_FILENAME, DEFAULT_QWEN4_LORA_FILENAME,
    DEFAULT_QWEN4_MODEL_FILENAME, DEFAULT_QWEN36_OPUS_MODEL_FILENAME, DEFAULT_SLM_AUDIT_LOG,
    DEFAULT_SLM_ENDPOINT, DEFAULT_SLM_MODEL, FrontierPacketCfg, LayerRole, MermaidCfg,
    RATTLE_SCHEMA_VERSION, REQUIRED_REASONING_EFFORT, RattleDiagnostic, RattleExitCode,
    RattleGateConfig, RattleLayerConfig, RattleMutantException, RattleWorkspaceCfg,
    RewardHackingCfg, RustAntipatternsCfg, SlmSidecarCfg, TcbCfg, TrustBoundaryCfg,
    load_rattle_config, parse_rattle_gate_toml,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStrictness {
    Lenient,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Online,
    Offline,
}

#[must_use]
pub fn normalize_rel_path(raw: &str) -> String {
    let stripped_verbatim = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    };
    let mut normalized = stripped_verbatim.replace('\\', "/");
    if let Some(rest) = normalized.strip_prefix("//?/UNC/") {
        normalized = format!("//{rest}");
    } else if let Some(rest) = normalized.strip_prefix("//?/") {
        normalized = rest.to_owned();
    }
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_owned();
    }
    normalized
}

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
    #[error("invalid boundaries.toml policy: {0}")]
    InvalidPolicy(String),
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
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub crates: Vec<String>,
    #[serde(default)]
    pub allow_depends_on: Vec<String>,
    #[serde(default)]
    pub forbid_crates: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_intra_zone: bool,
    #[serde(default)]
    pub allow_unsafe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundariesPolicy {
    #[serde(default)]
    pub policy_mode: PolicyMode,
    #[serde(default = "default_true")]
    pub allow_prelude_glob: bool,
    #[serde(default)]
    pub allow_mod_rs: bool,
    #[serde(default = "default_receipt_extra_globs")]
    pub receipt_extra_globs: Vec<String>,
    #[serde(default)]
    pub zones: Vec<ZoneConfig>,
    #[serde(default)]
    pub decisions: Vec<DecisionConfig>,
    #[serde(default)]
    pub waivers: Vec<WaiverConfig>,
    #[serde(default)]
    pub zone_governance: BTreeMap<String, ZoneGovernance>,
}

impl BoundariesPolicy {
    #[must_use]
    pub fn resolve_zone(&self, pkg_name: &str, component: &str) -> Option<&ZoneConfig> {
        self.zones
            .iter()
            .find(|z| z.crates.iter().any(|c| crate_name_matches(c, pkg_name)))
            .or_else(|| {
                self.zones
                    .iter()
                    .find(|z| z.modules.iter().any(|m| m == component))
            })
            .or_else(|| {
                self.zones
                    .iter()
                    .find(|z| z.modules.iter().any(|m| crate_name_matches(m, pkg_name)))
            })
    }

    #[must_use]
    pub fn crate_allows_unsafe(&self, pkg_name: &str) -> bool {
        self.zones
            .iter()
            .any(|z| z.allow_unsafe && z.crates.iter().any(|c| crate_name_matches(c, pkg_name)))
    }

    #[must_use]
    pub fn zone_governance(&self, zone_name: &str) -> Option<&ZoneGovernance> {
        self.zone_governance.get(zone_name)
    }

    #[must_use]
    pub fn is_zone_frozen(&self, zone_name: &str) -> bool {
        self.zone_governance
            .get(zone_name)
            .is_some_and(|g| g.lock_mode.is_frozen())
    }

    #[must_use]
    pub fn is_zone_sans_io(&self, zone_name: &str) -> bool {
        self.zone_governance
            .get(zone_name)
            .is_some_and(|g| g.sans_io.is_sans_io())
    }
}

fn crate_name_matches(declared: &str, pkg_name: &str) -> bool {
    declared == pkg_name || declared.replace('-', "_") == pkg_name.replace('-', "_")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTargetSummary {
    pub name: String,
    pub has_lib_or_proc_macro: bool,
}

pub fn parse_boundaries_toml(raw: &str) -> Result<BoundariesPolicy, PolicyError> {
    governance::parse_raw_boundaries_toml(raw)
}

#[must_use]
pub fn synthesize_zero_config(packages: &[PackageTargetSummary]) -> BoundariesPolicy {
    let all_names: Vec<String> = packages.iter().map(|pkg| pkg.name.clone()).collect();
    let zones = packages
        .iter()
        .map(|pkg| {
            let allow_depends_on = all_names
                .iter()
                .filter(|other| other.as_str() != pkg.name.as_str())
                .cloned()
                .collect();
            ZoneConfig {
                name: pkg.name.clone(),
                profile: if pkg.has_lib_or_proc_macro {
                    ZoneProfile::Application
                } else {
                    ZoneProfile::AppShell
                },
                modules: vec![pkg.name.clone()],
                crates: Vec::new(),
                allow_depends_on,
                forbid_crates: Vec::new(),
                allow_intra_zone: true,
                allow_unsafe: false,
            }
        })
        .collect();
    BoundariesPolicy {
        policy_mode: PolicyMode::ZeroConfig,
        allow_prelude_glob: true,
        allow_mod_rs: false,
        receipt_extra_globs: default_receipt_extra_globs(),
        zones,
        decisions: Vec::new(),
        waivers: Vec::new(),
        zone_governance: BTreeMap::new(),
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
    normalize_rel_path(raw.trim())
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZoneIoMode {
    #[default]
    Unrestricted,
    SansIo,
}

impl ZoneIoMode {
    #[must_use]
    pub const fn is_sans_io(self) -> bool {
        matches!(self, Self::SansIo)
    }
}

impl Serialize for ZoneIoMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(self.is_sans_io())
    }
}

impl<'de> Deserialize<'de> for ZoneIoMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(if bool::deserialize(deserializer)? {
            Self::SansIo
        } else {
            Self::Unrestricted
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Prod,
    Test,
    Unlinked,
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
