use super::{
    ChatTemplateKwargsCfg, ClippyForceCfg, ClippyTestAllowances, CohesionCfg, DEFAULT_FAIL_LOG,
    DEFAULT_LOCK_FILE, DEFAULT_SLM_AUDIT_LOG, DEFAULT_SLM_ENDPOINT, DEFAULT_SLM_MODEL,
    FrontierPacketCfg, MermaidCfg, MutationCfg, RATTLE_SCHEMA_VERSION, REQUIRED_REASONING_EFFORT,
    RattleGateConfig, RattleWorkspaceCfg, RewardHackingCfg, RustAntipatternsCfg, SlmSidecarCfg,
    TcbCfg, TrustBoundaryCfg,
};

impl Default for RattleGateConfig {
    fn default() -> Self {
        Self {
            schema_version: default_schema(),
            policy_mode: crate::policy::PolicyMode::default(),
            workspace: RattleWorkspaceCfg::default(),
            trust_boundary: TrustBoundaryCfg::default(),
            clippy_force: ClippyForceCfg::default(),
            layers: Vec::new(),
            tcb: TcbCfg::default(),
            cohesion: CohesionCfg::default(),
            rust_antipatterns: RustAntipatternsCfg::default(),
            reward_hacking: RewardHackingCfg::default(),
            mutation: MutationCfg::default(),
            mutant_exceptions: Vec::new(),
            mermaid: MermaidCfg::default(),
            slm_sidecar: SlmSidecarCfg::default(),
            frontier_packet: FrontierPacketCfg::default(),
        }
    }
}

impl Default for RattleWorkspaceCfg {
    fn default() -> Self {
        Self {
            edition: default_edition(),
            base_ref: default_base_ref(),
            lock_file: default_lock_file(),
            fail_log: default_fail_log(),
            slm_audit_log: default_slm_audit_log(),
            max_inline_diagnostics: default_max_inline(),
            legacy_alias: None,
        }
    }
}

impl Default for TrustBoundaryCfg {
    fn default() -> Self {
        Self {
            protected_globs: default_protected_globs(),
            lock_cargo_lints: true,
            lock_existing_tests: true,
        }
    }
}

impl Default for ClippyForceCfg {
    fn default() -> Self {
        Self {
            cognitive_complexity_max: default_cog_max(),
            fn_lines_max: default_fn_lines(),
            fn_args_max: default_fn_args(),
            fn_bool_params_max: default_fn_bools(),
            struct_bool_fields_max: default_struct_bools(),
            extra_forbid: Vec::new(),
            test_allowances: ClippyTestAllowances::default(),
        }
    }
}

impl Default for TcbCfg {
    fn default() -> Self {
        Self {
            allowed_crates: Vec::new(),
            allowed_modules: Vec::new(),
            init_modules: Vec::new(),
            require_safety_comment: true,
            min_safety_comment_chars: default_min_chars(),
            single_unsafe_op_per_block: true,
            allowed_expect_lints: Vec::new(),
            min_expect_reason_chars: default_min_chars(),
        }
    }
}

impl Default for CohesionCfg {
    fn default() -> Self {
        Self {
            banned_module_names: default_banned_mods(),
            max_prod_loc: default_prod_loc(),
            max_total_loc: default_total_loc(),
            max_nesting_depth: default_nesting(),
            max_module_fan_out: default_fan_out(),
            composition_root_max_prod_loc: default_comp_prod_loc(),
            composition_root_max_fan_out: default_comp_fan_out(),
            max_tramp_pass_depth: default_tramp_depth(),
            data_clump_min_fields: default_clump(),
            data_clump_min_occurrences: default_clump(),
            composition_roots: Vec::new(),
            public_value_structs: Vec::new(),
            open_enums: Vec::new(),
        }
    }
}

impl Default for RustAntipatternsCfg {
    fn default() -> Self {
        Self {
            max_capacity_hint_literal: default_cap_hint(),
            max_god_mutex_fields: default_mutex_fields(),
            max_generic_fn_loc: default_generic_loc(),
            max_generic_fn_stmts: default_generic_stmts(),
            max_thin_generic_wrapper_loc: default_thin_wrapper(),
            allowed_deref_types: Vec::new(),
            allowed_refcell_modules: Vec::new(),
        }
    }
}

impl Default for RewardHackingCfg {
    fn default() -> Self {
        Self {
            min_cross_match_str_len: default_min_str(),
            benign_result_fallbacks: vec!["std::env::var".to_owned()],
            compile_fail_harnesses: Vec::new(),
        }
    }
}

impl Default for MutationCfg {
    fn default() -> Self {
        Self {
            enabled_in_audit: true,
            timeout_multiplier: default_timeout_multiplier(),
            flag_redundant_zero_kill_tests: true,
        }
    }
}

impl Default for MermaidCfg {
    fn default() -> Self {
        Self {
            spec_dir: default_spec_dir(),
            require_locked_hash: true,
            max_new_cross_edges: default_max_new_edges(),
            max_node_degree_delta: default_max_deg_delta(),
        }
    }
}

impl Default for ChatTemplateKwargsCfg {
    fn default() -> Self {
        Self {
            enable_thinking: true,
            reasoning_effort: default_reasoning_effort(),
        }
    }
}

impl Default for SlmSidecarCfg {
    fn default() -> Self {
        Self {
            endpoint: default_slm_endpoint(),
            model: default_slm_model(),
            models_dir: None,
            model_filename: None,
            lora_filename: None,
            expected_model_sha256: None,
            expected_lora_sha256: None,
            enable_thinking: true,
            reasoning_effort: default_reasoning_effort(),
            chat_template_kwargs: None,
            tcb_enable_thinking: true,
            reasoning_budget: default_reasoning_budget(),
            fit_target_mib: default_fit_target_mib(),
            timeout_ms: default_timeout_ms(),
            tcb_timeout_ms: default_tcb_timeout_ms(),
            max_slices_per_audit: default_max_slices(),
            min_slice_lines: default_min_slice_lines(),
            max_slice_lines: default_max_slice_lines(),
            max_diff_scout_slices: default_max_diff_scout_slices(),
            diff_scout_max_lines: default_diff_scout_max_lines(),
            diff_scout_confidence_threshold: default_diff_scout_conf(),
            max_linked_context_lines: default_max_linked_context_lines(),
            max_test_scout_slices: default_max_test_scout_slices(),
            context_size: default_context_size(),
            max_input_tokens: default_max_input_tok(),
            max_completion_tokens: default_max_comp_tok(),
            tcb_max_completion_tokens: default_tcb_comp_tok(),
            temperature: 0.0,
            top_p: default_top_p(),
            repeat_penalty: default_repeat_penalty(),
            seed: default_seed(),
            escalation_confidence_threshold: default_esc_conf(),
            tcb_soundness_confidence_min: default_tcb_conf(),
        }
    }
}

impl Default for FrontierPacketCfg {
    fn default() -> Self {
        Self {
            max_packet_tokens: default_packet_tokens(),
            include_callee_signatures: true,
            include_mermaid_diff: true,
            output_formats: default_output_formats(),
        }
    }
}

pub(super) const fn default_true() -> bool {
    true
}
pub(super) fn default_schema() -> String {
    RATTLE_SCHEMA_VERSION.to_owned()
}
pub(super) fn default_edition() -> String {
    "2024".to_owned()
}
pub(super) fn default_base_ref() -> String {
    "HEAD".to_owned()
}
pub(super) fn default_lock_file() -> String {
    DEFAULT_LOCK_FILE.to_owned()
}
pub(super) fn default_fail_log() -> String {
    DEFAULT_FAIL_LOG.to_owned()
}
pub(super) fn default_slm_audit_log() -> String {
    DEFAULT_SLM_AUDIT_LOG.to_owned()
}
pub(super) const fn default_max_inline() -> usize {
    10
}
pub(super) fn default_protected_globs() -> Vec<String> {
    [
        "rattle-gate.toml",
        "boundaries.toml",
        "clippy.toml",
        ".clippy.toml",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "rustfmt.toml",
        "deny.toml",
        "specs/**/*.mmd",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
pub(super) const fn default_cog_max() -> u32 {
    20
}
pub(super) const fn default_fn_lines() -> u32 {
    120
}
pub(super) const fn default_fn_args() -> u32 {
    5
}
pub(super) const fn default_fn_bools() -> u32 {
    2
}
pub(super) const fn default_struct_bools() -> u32 {
    2
}
pub(super) const fn default_min_chars() -> usize {
    16
}
pub(super) fn default_banned_mods() -> Vec<String> {
    [
        "utils", "helpers", "common", "types", "misc", "manager", "shared", "aux", "ext", "ops",
        "mod",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
pub(super) const fn default_prod_loc() -> usize {
    800
}
pub(super) const fn default_total_loc() -> usize {
    1100
}
pub(super) const fn default_nesting() -> usize {
    4
}
pub(super) const fn default_fan_out() -> usize {
    12
}
pub(super) const fn default_comp_prod_loc() -> usize {
    800
}
pub(super) const fn default_comp_fan_out() -> usize {
    18
}
pub(super) const fn default_tramp_depth() -> usize {
    1
}
pub(super) const fn default_clump() -> usize {
    3
}
pub(super) const fn default_cap_hint() -> u64 {
    64
}
pub(super) const fn default_mutex_fields() -> usize {
    3
}
pub(super) const fn default_generic_loc() -> usize {
    40
}
pub(super) const fn default_generic_stmts() -> usize {
    35
}
pub(super) const fn default_thin_wrapper() -> usize {
    8
}
pub(super) const fn default_min_str() -> usize {
    4
}
pub(super) fn default_spec_dir() -> String {
    "specs".to_owned()
}
pub(super) const fn default_max_new_edges() -> usize {
    6
}
pub(super) const fn default_max_deg_delta() -> usize {
    4
}
pub(super) fn default_slm_endpoint() -> String {
    DEFAULT_SLM_ENDPOINT.to_owned()
}
pub(super) fn default_slm_model() -> String {
    DEFAULT_SLM_MODEL.to_owned()
}
pub(super) const fn default_reasoning_budget() -> i32 {
    3_072
}
pub(super) fn default_reasoning_effort() -> String {
    REQUIRED_REASONING_EFFORT.to_owned()
}
pub(super) const fn default_fit_target_mib() -> usize {
    1_024
}
pub(super) const fn default_timeout_ms() -> u64 {
    240_000
}
pub(super) const fn default_tcb_timeout_ms() -> u64 {
    300_000
}
pub(super) const fn default_max_slices() -> usize {
    8
}
pub(super) const fn default_min_slice_lines() -> usize {
    40
}
pub(super) const fn default_max_slice_lines() -> usize {
    80
}
pub(super) const fn default_max_diff_scout_slices() -> usize {
    6
}
pub(super) const fn default_diff_scout_max_lines() -> usize {
    120
}
pub(super) const fn default_diff_scout_conf() -> f64 {
    0.70
}
pub(super) const fn default_max_linked_context_lines() -> usize {
    200
}
pub(super) const fn default_max_test_scout_slices() -> usize {
    2
}
pub(super) const fn default_timeout_multiplier() -> f64 {
    3.0
}
pub(super) const fn default_top_p() -> f64 {
    1.0
}
pub(super) const fn default_repeat_penalty() -> f64 {
    1.05
}
pub(super) const fn default_seed() -> u64 {
    42
}
pub(super) fn default_output_formats() -> Vec<String> {
    vec!["json".to_owned(), "markdown".to_owned()]
}
pub(super) const fn default_context_size() -> usize {
    16_384
}
pub(super) const fn default_max_input_tok() -> usize {
    10_240
}
pub(super) const fn default_max_comp_tok() -> usize {
    4_096
}
pub(super) const fn default_tcb_comp_tok() -> usize {
    4_096
}
pub(super) const fn default_esc_conf() -> f64 {
    0.78
}
pub(super) const fn default_tcb_conf() -> f64 {
    0.85
}
pub(super) const fn default_packet_tokens() -> usize {
    12_000
}
