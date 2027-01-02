mod defaults;
mod loader;

use serde::{Deserialize, Serialize};

use super::{PolicyMode, ZoneProfile};
use defaults::{
    default_banned_mods, default_base_ref, default_cap_hint, default_clump, default_cog_max,
    default_comp_fan_out, default_comp_prod_loc, default_context_size, default_diff_scout_conf,
    default_diff_scout_max_lines, default_edition, default_esc_conf, default_fail_log,
    default_fan_out, default_fit_target_mib, default_fn_args, default_fn_bools, default_fn_lines,
    default_generic_loc, default_generic_stmts, default_lock_file, default_max_comp_tok,
    default_max_deg_delta, default_max_diff_scout_slices, default_max_inline,
    default_max_input_tok, default_max_linked_context_lines, default_max_new_edges,
    default_max_slice_lines, default_max_slices, default_max_test_scout_slices, default_min_chars,
    default_min_slice_lines, default_min_str, default_mutex_fields, default_nesting,
    default_output_formats, default_packet_tokens, default_prod_loc, default_protected_globs,
    default_reasoning_budget, default_reasoning_effort, default_repeat_penalty, default_schema,
    default_seed, default_slm_audit_log, default_slm_endpoint, default_slm_model, default_spec_dir,
    default_struct_bools, default_tcb_comp_tok, default_tcb_conf, default_tcb_timeout_ms,
    default_thin_wrapper, default_timeout_ms, default_timeout_multiplier, default_top_p,
    default_total_loc, default_tramp_depth, default_true,
};
pub use loader::{load_rattle_config, parse_rattle_gate_toml};

pub const RATTLE_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_LOCK_FILE: &str = ".rattle-gate/trust.lock";
pub const DEFAULT_FAIL_LOG: &str = ".rattle-gate/last_fail.log";
pub const DEFAULT_SLM_AUDIT_LOG: &str = ".rattle-gate/slm_audit.jsonl";
pub const DEFAULT_SLM_ENDPOINT: &str = "http://127.0.0.1:8091/v1/chat/completions";
pub const DEFAULT_SLM_MODEL: &str = "gpt-oss-20b-coding-distill";
pub const DEFAULT_QWEN36_OPUS_MODEL_FILENAME: &str =
    "qwen36-opus/Qwen3.6-35B-A3B-Claude-4.6-Opus-Reasoning-Distilled.Q4_K_M.gguf";
pub const DEFAULT_GPT_OSS_MODEL_FILENAME: &str =
    "gpt-oss-20b/gpt-oss-20b-Coding-Distill.MXFP4.gguf";
pub const DEFAULT_MODEL_FILENAME: &str = "Nanbeige4.3-3B-Q4_K_M.gguf";
pub const DEFAULT_QWEN4_MODEL_FILENAME: &str =
    "qwen4-opencode/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf";
pub const DEFAULT_QWEN4_LORA_FILENAME: &str =
    "qwen4-opencode/Qwen4-35B-A3B-opencode-adapted-lora-F16.gguf";
pub const REQUIRED_REASONING_EFFORT: &str = "xhigh";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RattleExitCode {
    Pass = 0,
    HookBlock = 2,
    TrustViolation = 10,
    ClippyForbid = 11,
    ArchOrAntipattern = 12,
    HackOrWeakTest = 13,
    MutationFailure = 14,
    MermaidMismatch = 15,
    SlmEscalation = 16,
    ConfigOrCliError = 64,
    ToolMissing = 65,
    SlmUnreachable = 66,
}

impl RattleExitCode {
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn apply_hook_override(self, hook_code: Option<u8>) -> u8 {
        match (self, hook_code) {
            (Self::Pass, _) => 0,
            (code, None) => code.code(),
            (_, Some(override_code)) => override_code,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RattleDiagnostic {
    pub rule_id: String,
    pub exit_code: u8,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub fix: String,
}

impl RattleDiagnostic {
    #[must_use]
    pub fn format_inline(&self) -> String {
        format!(
            "[{}] {}:{}:{}: {} | fix: {}",
            self.rule_id, self.file, self.line, self.col, self.message, self.fix
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerRole {
    #[default]
    Domain,
    Application,
    Infra,
    Dto,
    Config,
    IngressParser,
    AppShell,
}

impl LayerRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Application => "application",
            Self::Infra => "infra",
            Self::Dto => "dto",
            Self::Config => "config",
            Self::IngressParser => "ingress_parser",
            Self::AppShell => "app_shell",
        }
    }

    const fn to_zone_profile(self) -> ZoneProfile {
        match self {
            Self::Domain => ZoneProfile::DomainModel,
            Self::AppShell => ZoneProfile::AppShell,
            Self::Application | Self::Infra | Self::Dto | Self::Config | Self::IngressParser => {
                ZoneProfile::Application
            }
        }
    }

    const fn from_zone_profile(profile: ZoneProfile) -> Self {
        match profile {
            ZoneProfile::DomainModel => Self::Domain,
            ZoneProfile::Application => Self::Application,
            ZoneProfile::AppShell => Self::AppShell,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RattleLayerConfig {
    pub name: String,
    #[serde(default)]
    pub crates: Vec<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub allow_depends_on: Vec<String>,
    #[serde(default)]
    pub forbid_crates: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_intra_layer: bool,
    #[serde(default)]
    pub role: LayerRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RattleWorkspaceCfg {
    #[serde(default = "default_edition")]
    pub edition: String,
    #[serde(default = "default_base_ref")]
    pub base_ref: String,
    #[serde(default = "default_lock_file")]
    pub lock_file: String,
    #[serde(default = "default_fail_log")]
    pub fail_log: String,
    #[serde(default = "default_slm_audit_log")]
    pub slm_audit_log: String,
    #[serde(default = "default_max_inline")]
    pub max_inline_diagnostics: usize,
    #[serde(default)]
    pub legacy_alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBoundaryCfg {
    #[serde(default = "default_protected_globs")]
    pub protected_globs: Vec<String>,
    #[serde(default = "default_true")]
    pub lock_cargo_lints: bool,
    #[serde(default = "default_true")]
    pub lock_existing_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClippyTestAllowances(u8);

impl ClippyTestAllowances {
    const UNWRAP: u8 = 1 << 0;
    const EXPECT: u8 = 1 << 1;
    const PANIC: u8 = 1 << 2;
    const INDEXING: u8 = 1 << 3;
    const ALL: u8 = Self::UNWRAP | Self::EXPECT | Self::PANIC | Self::INDEXING;

    const fn allow_unwrap(self) -> bool {
        (self.0 & Self::UNWRAP) != 0
    }
    const fn allow_expect(self) -> bool {
        (self.0 & Self::EXPECT) != 0
    }
    const fn allow_panic(self) -> bool {
        (self.0 & Self::PANIC) != 0
    }
    const fn allow_indexing_slicing(self) -> bool {
        (self.0 & Self::INDEXING) != 0
    }
    const fn set_flag(&mut self, bit: u8, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }
}

impl Default for ClippyTestAllowances {
    fn default() -> Self {
        Self(Self::ALL)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClippyForceCfg {
    #[serde(default = "default_cog_max")]
    pub cognitive_complexity_max: u32,
    #[serde(default = "default_fn_lines")]
    pub fn_lines_max: u32,
    #[serde(default = "default_fn_args")]
    pub fn_args_max: u32,
    #[serde(default = "default_fn_bools")]
    pub fn_bool_params_max: u32,
    #[serde(default = "default_struct_bools")]
    pub struct_bool_fields_max: u32,
    #[serde(default)]
    pub extra_forbid: Vec<String>,
    #[serde(skip)]
    test_allowances: ClippyTestAllowances,
}

impl ClippyForceCfg {
    #[must_use]
    pub const fn allow_unwrap_in_tests(&self) -> bool {
        self.test_allowances.allow_unwrap()
    }
    #[must_use]
    pub const fn allow_expect_in_tests(&self) -> bool {
        self.test_allowances.allow_expect()
    }
    #[must_use]
    pub const fn allow_panic_in_tests(&self) -> bool {
        self.test_allowances.allow_panic()
    }
    #[must_use]
    pub const fn allow_indexing_slicing_in_tests(&self) -> bool {
        self.test_allowances.allow_indexing_slicing()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbCfg {
    #[serde(default)]
    pub allowed_crates: Vec<String>,
    #[serde(default)]
    pub allowed_modules: Vec<String>,
    #[serde(default)]
    pub init_modules: Vec<String>,
    #[serde(default = "default_true")]
    pub require_safety_comment: bool,
    #[serde(default = "default_min_chars")]
    pub min_safety_comment_chars: usize,
    #[serde(default = "default_true")]
    pub single_unsafe_op_per_block: bool,
    #[serde(default)]
    pub allowed_expect_lints: Vec<String>,
    #[serde(default = "default_min_chars")]
    pub min_expect_reason_chars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohesionCfg {
    #[serde(default = "default_banned_mods")]
    pub banned_module_names: Vec<String>,
    #[serde(default = "default_prod_loc")]
    pub max_prod_loc: usize,
    #[serde(default = "default_total_loc")]
    pub max_total_loc: usize,
    #[serde(default = "default_nesting")]
    pub max_nesting_depth: usize,
    #[serde(default = "default_fan_out")]
    pub max_module_fan_out: usize,
    #[serde(default = "default_comp_prod_loc")]
    pub composition_root_max_prod_loc: usize,
    #[serde(default = "default_comp_fan_out")]
    pub composition_root_max_fan_out: usize,
    #[serde(default = "default_tramp_depth")]
    pub max_tramp_pass_depth: usize,
    #[serde(default = "default_clump")]
    pub data_clump_min_fields: usize,
    #[serde(default = "default_clump")]
    pub data_clump_min_occurrences: usize,
    #[serde(default)]
    pub composition_roots: Vec<String>,
    #[serde(default)]
    pub public_value_structs: Vec<String>,
    #[serde(default)]
    pub open_enums: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustAntipatternsCfg {
    #[serde(default = "default_cap_hint")]
    pub max_capacity_hint_literal: u64,
    #[serde(default = "default_mutex_fields")]
    pub max_god_mutex_fields: usize,
    #[serde(default = "default_generic_loc")]
    pub max_generic_fn_loc: usize,
    #[serde(default = "default_generic_stmts")]
    pub max_generic_fn_stmts: usize,
    #[serde(default = "default_thin_wrapper")]
    pub max_thin_generic_wrapper_loc: usize,
    #[serde(default)]
    pub allowed_deref_types: Vec<String>,
    #[serde(default)]
    pub allowed_refcell_modules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewardHackingCfg {
    #[serde(default = "default_min_str")]
    pub min_cross_match_str_len: usize,
    #[serde(default)]
    pub benign_result_fallbacks: Vec<String>,
    #[serde(default)]
    pub compile_fail_harnesses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationCfg {
    #[serde(default = "default_true")]
    pub enabled_in_audit: bool,
    #[serde(default = "default_timeout_multiplier")]
    pub timeout_multiplier: f64,
    #[serde(default = "default_true")]
    pub flag_redundant_zero_kill_tests: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RattleMutantException {
    pub file: String,
    pub function: String,
    pub replacement: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MermaidCfg {
    #[serde(default = "default_spec_dir")]
    pub spec_dir: String,
    #[serde(default = "default_true")]
    pub require_locked_hash: bool,
    #[serde(default = "default_max_new_edges")]
    pub max_new_cross_edges: usize,
    #[serde(default = "default_max_deg_delta")]
    pub max_node_degree_delta: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatTemplateKwargsCfg {
    #[serde(default = "default_true")]
    pub enable_thinking: bool,
    #[serde(default = "default_reasoning_effort")]
    pub reasoning_effort: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlmSidecarCfg {
    #[serde(default = "default_slm_endpoint")]
    pub endpoint: String,
    #[serde(default = "default_slm_model")]
    pub model: String,
    #[serde(default)]
    pub models_dir: Option<String>,
    #[serde(default)]
    pub model_filename: Option<String>,
    #[serde(default)]
    pub lora_filename: Option<String>,
    #[serde(default)]
    pub expected_model_sha256: Option<String>,
    #[serde(default)]
    pub expected_lora_sha256: Option<String>,
    #[serde(default = "default_true")]
    pub enable_thinking: bool,
    #[serde(default = "default_reasoning_effort")]
    pub reasoning_effort: String,
    #[serde(default)]
    pub chat_template_kwargs: Option<ChatTemplateKwargsCfg>,
    #[serde(default = "default_true")]
    pub tcb_enable_thinking: bool,
    #[serde(default = "default_reasoning_budget")]
    pub reasoning_budget: i32,
    #[serde(default = "default_fit_target_mib")]
    pub fit_target_mib: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_tcb_timeout_ms")]
    pub tcb_timeout_ms: u64,
    #[serde(default = "default_max_slices")]
    pub max_slices_per_audit: usize,
    #[serde(default = "default_min_slice_lines")]
    pub min_slice_lines: usize,
    #[serde(default = "default_max_slice_lines")]
    pub max_slice_lines: usize,
    #[serde(default = "default_max_diff_scout_slices")]
    pub max_diff_scout_slices: usize,
    #[serde(default = "default_diff_scout_max_lines")]
    pub diff_scout_max_lines: usize,
    #[serde(default = "default_diff_scout_conf")]
    pub diff_scout_confidence_threshold: f64,
    #[serde(default = "default_max_linked_context_lines")]
    pub max_linked_context_lines: usize,
    #[serde(default = "default_max_test_scout_slices")]
    pub max_test_scout_slices: usize,
    #[serde(default = "default_context_size")]
    pub context_size: usize,
    #[serde(default = "default_max_input_tok")]
    pub max_input_tokens: usize,
    #[serde(default = "default_max_comp_tok")]
    pub max_completion_tokens: usize,
    #[serde(default = "default_tcb_comp_tok")]
    pub tcb_max_completion_tokens: usize,
    #[serde(default)]
    pub temperature: f64,
    #[serde(default = "default_top_p")]
    pub top_p: f64,
    #[serde(default = "default_repeat_penalty")]
    pub repeat_penalty: f64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_esc_conf")]
    pub escalation_confidence_threshold: f64,
    #[serde(default = "default_tcb_conf")]
    pub tcb_soundness_confidence_min: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontierPacketCfg {
    #[serde(default = "default_packet_tokens")]
    pub max_packet_tokens: usize,
    #[serde(default = "default_true")]
    pub include_callee_signatures: bool,
    #[serde(default = "default_true")]
    pub include_mermaid_diff: bool,
    #[serde(default = "default_output_formats")]
    pub output_formats: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RattleGateConfig {
    #[serde(default = "default_schema")]
    pub schema_version: String,
    #[serde(default)]
    pub policy_mode: PolicyMode,
    #[serde(default)]
    workspace: RattleWorkspaceCfg,
    #[serde(default)]
    trust_boundary: TrustBoundaryCfg,
    #[serde(default)]
    clippy_force: ClippyForceCfg,
    #[serde(default)]
    pub layers: Vec<RattleLayerConfig>,
    #[serde(default)]
    tcb: TcbCfg,
    #[serde(default)]
    cohesion: CohesionCfg,
    #[serde(default)]
    rust_antipatterns: RustAntipatternsCfg,
    #[serde(default)]
    reward_hacking: RewardHackingCfg,
    #[serde(default)]
    mutation: MutationCfg,
    #[serde(default)]
    pub mutant_exceptions: Vec<RattleMutantException>,
    #[serde(default)]
    mermaid: MermaidCfg,
    #[serde(default)]
    slm_sidecar: SlmSidecarCfg,
    #[serde(default)]
    frontier_packet: FrontierPacketCfg,
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_rattle_gate_toml_and_adapts_legacy_boundaries() {
        use super::{RattleExitCode, RattleGateConfig, parse_rattle_gate_toml};
        use crate::policy::parse_boundaries_toml;
        let raw = r#"
schema_version = "1.0"
[[layers]]
name = "domain"
modules = ["core"]
allow_depends_on = []
role = "domain"
[tcb]
allowed_modules = ["domain::simd"]
[slm_sidecar]
max_slice_lines = 80
"#;
        let cfg = parse_rattle_gate_toml(raw).unwrap();
        assert_eq!(cfg.layers.len(), 1);
        assert!(cfg.is_tcb_path("src/simd.rs", "demo"));
        assert!(!cfg.is_tcb_path("src/other.rs", "demo"));
        assert_eq!(RattleExitCode::MermaidMismatch.code(), 15);
        assert_eq!(
            RattleExitCode::SlmEscalation.apply_hook_override(Some(2)),
            2
        );

        let legacy = parse_boundaries_toml(
            "[[zones]]\nname=\"ffi\"\nprofile=\"application\"\ncrates=[\"ffi-leaf\"]\nallow_unsafe=true\n",
        )
        .unwrap();
        let adapted = RattleGateConfig::from_boundaries_policy(&legacy);
        assert_eq!(adapted.tcb.allowed_crates, vec!["ffi-leaf"]);
        assert!(
            adapted
                .to_boundaries_policy()
                .crate_allows_unsafe("ffi-leaf")
        );
    }

    #[test]
    fn rejects_slice_line_cap_over_80() {
        use super::{SlmSidecarCfg, parse_rattle_gate_toml};
        use crate::policy::PolicyError;
        assert_eq!(SlmSidecarCfg::default().context_size, 16_384);
        let err = parse_rattle_gate_toml("[slm_sidecar]\nmax_slice_lines = 120\n").unwrap_err();
        assert!(matches!(err, PolicyError::InvalidPolicy(_)));
        let low = parse_rattle_gate_toml("[slm_sidecar]\ncontext_size = 128\n").unwrap_err();
        assert!(matches!(low, PolicyError::InvalidPolicy(_)));
        let high = parse_rattle_gate_toml("[slm_sidecar]\ncontext_size = 900000\n").unwrap_err();
        assert!(matches!(high, PolicyError::InvalidPolicy(_)));
    }

    #[test]
    fn validates_reasoning_budget_and_tcb_defaults() {
        use super::{SlmSidecarCfg, parse_rattle_gate_toml};
        use crate::policy::PolicyError;

        let defaults = SlmSidecarCfg::default();
        assert_eq!(defaults.reasoning_budget, 3_072);
        assert!(defaults.enable_thinking);
        assert!(defaults.tcb_enable_thinking);
        assert_eq!(defaults.reasoning_effort, "xhigh");
        assert_eq!(defaults.max_completion_tokens, 4_096);
        assert_eq!(defaults.tcb_max_completion_tokens, 4_096);
        assert_eq!(defaults.timeout_ms, 240_000);
        assert_eq!(defaults.tcb_timeout_ms, 300_000);
        assert_eq!(defaults.fit_target_mib, 1_024);

        for valid in [-1, 1_024, 3_072] {
            let cfg =
                parse_rattle_gate_toml(&format!("[slm_sidecar]\nreasoning_budget = {valid}\n"))
                    .unwrap();
            assert_eq!(cfg.slm_sidecar().reasoning_budget, valid);
        }
        let max_cfg = parse_rattle_gate_toml(
            "[slm_sidecar]\nreasoning_budget = 65536\nmax_completion_tokens = 65537\ntcb_max_completion_tokens = 65537\n",
        )
        .unwrap();
        assert_eq!(max_cfg.slm_sidecar().reasoning_budget, 65_536);

        for invalid in [
            "[slm_sidecar]\nreasoning_budget = -2\n",
            "[slm_sidecar]\nreasoning_budget = 0\n",
            "[slm_sidecar]\nreasoning_budget = 65537\n",
            "[slm_sidecar]\nreasoning_budget = 70000\n",
            "[slm_sidecar]\nreasoning_budget = 4096\n",
            "[slm_sidecar]\nenable_thinking = false\n",
            "[slm_sidecar]\ntcb_enable_thinking = false\n",
            "[slm_sidecar]\nreasoning_effort = \"low\"\n",
            "[slm_sidecar]\nchat_template_kwargs = { enable_thinking = true, reasoning_effort = \"high\" }\n",
            "[slm_sidecar]\nfit_target_mib = 64\n",
            "[slm_sidecar]\ntcb_max_completion_tokens = 0\n",
            "[slm_sidecar]\nmax_completion_tokens = 0\n",
        ] {
            let err = parse_rattle_gate_toml(invalid).unwrap_err();
            assert!(
                matches!(err, PolicyError::InvalidPolicy(_)),
                "case={invalid}"
            );
        }
    }

    #[test]
    fn slm_config_validation_rejects_out_of_range_values() {
        use super::parse_rattle_gate_toml;
        use crate::policy::PolicyError;

        for bad in [
            "[slm_sidecar]\ntemperature = 3.0\n",
            "[slm_sidecar]\ntop_p = 0.0\n",
            "[slm_sidecar]\nrepeat_penalty = 0.1\n",
            "[slm_sidecar]\nmin_slice_lines = 90\n",
            "[mutation]\ntimeout_multiplier = 0.0\n",
            "[frontier_packet]\noutput_formats = [\"xml\"]\n",
        ] {
            assert!(matches!(
                parse_rattle_gate_toml(bad).unwrap_err(),
                PolicyError::InvalidPolicy(_)
            ));
        }
    }

    #[test]
    fn diff_scout_defaults_and_validation_bounds() {
        use super::{SlmSidecarCfg, parse_rattle_gate_toml};
        use crate::policy::PolicyError;

        let defaults = SlmSidecarCfg::default();
        assert_eq!(defaults.max_diff_scout_slices, 6);
        assert_eq!(defaults.diff_scout_max_lines, 120);
        assert!((defaults.diff_scout_confidence_threshold - 0.70).abs() < f64::EPSILON);

        let disabled =
            parse_rattle_gate_toml("[slm_sidecar]\nmax_diff_scout_slices = 0\n").unwrap();
        assert_eq!(disabled.slm_sidecar().max_diff_scout_slices, 0);

        let max_valid = parse_rattle_gate_toml(
            "[slm_sidecar]\nmax_diff_scout_slices = 64\ndiff_scout_max_lines = 240\ndiff_scout_confidence_threshold = 1.0\n",
        )
        .unwrap();
        assert_eq!(max_valid.slm_sidecar().max_diff_scout_slices, 64);
        assert_eq!(max_valid.slm_sidecar().diff_scout_max_lines, 240);

        for bad in [
            "[slm_sidecar]\nmax_diff_scout_slices = 65\n",
            "[slm_sidecar]\ndiff_scout_max_lines = 19\n",
            "[slm_sidecar]\ndiff_scout_max_lines = 241\n",
            "[slm_sidecar]\ndiff_scout_confidence_threshold = 0.0\n",
            "[slm_sidecar]\ndiff_scout_confidence_threshold = 1.1\n",
        ] {
            assert!(
                matches!(
                    parse_rattle_gate_toml(bad).unwrap_err(),
                    PolicyError::InvalidPolicy(_)
                ),
                "case={bad}"
            );
        }
    }

    #[test]
    fn gpt_oss_linked_context_and_test_scout_defaults_and_bounds() {
        use super::{
            DEFAULT_GPT_OSS_MODEL_FILENAME, DEFAULT_SLM_MODEL, SlmSidecarCfg,
            parse_rattle_gate_toml,
        };
        use crate::policy::PolicyError;

        let defaults = SlmSidecarCfg::default();
        assert_eq!(DEFAULT_SLM_MODEL, "gpt-oss-20b-coding-distill");
        assert_eq!(
            DEFAULT_GPT_OSS_MODEL_FILENAME,
            "gpt-oss-20b/gpt-oss-20b-Coding-Distill.MXFP4.gguf"
        );
        assert_eq!(defaults.max_linked_context_lines, 200);
        assert_eq!(defaults.max_test_scout_slices, 2);
        assert!((defaults.repeat_penalty - 1.05).abs() < f64::EPSILON);

        let valid = parse_rattle_gate_toml(
            "[slm_sidecar]\nmax_linked_context_lines = 400\nmax_test_scout_slices = 16\n",
        )
        .unwrap();
        assert_eq!(valid.slm_sidecar().max_linked_context_lines, 400);
        assert_eq!(valid.slm_sidecar().max_test_scout_slices, 16);

        let zero = parse_rattle_gate_toml(
            "[slm_sidecar]\nmax_linked_context_lines = 0\nmax_test_scout_slices = 0\n",
        )
        .unwrap();
        assert_eq!(zero.slm_sidecar().max_linked_context_lines, 0);
        assert_eq!(zero.slm_sidecar().max_test_scout_slices, 0);

        for bad in [
            "[slm_sidecar]\nmax_linked_context_lines = 401\n",
            "[slm_sidecar]\nmax_test_scout_slices = 17\n",
        ] {
            assert!(
                matches!(
                    parse_rattle_gate_toml(bad).unwrap_err(),
                    PolicyError::InvalidPolicy(_)
                ),
                "case={bad}"
            );
        }
    }
}
