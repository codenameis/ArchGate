use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use toml::Table;

use super::super::{
    BoundariesPolicy, PackageTargetSummary, PolicyError, ZoneConfig, normalize_rel_path,
    parse_boundaries_toml, synthesize_zero_config,
};
use super::{
    ClippyForceCfg, ClippyTestAllowances, CohesionCfg, FrontierPacketCfg, LayerRole, MermaidCfg,
    MutationCfg, REQUIRED_REASONING_EFFORT, RattleGateConfig, RattleLayerConfig,
    RattleWorkspaceCfg, RewardHackingCfg, RustAntipatternsCfg, SlmSidecarCfg, TcbCfg,
    TrustBoundaryCfg,
};

impl RattleGateConfig {
    #[must_use]
    pub const fn workspace(&self) -> &RattleWorkspaceCfg {
        &self.workspace
    }
    #[must_use]
    pub const fn trust_boundary(&self) -> &TrustBoundaryCfg {
        &self.trust_boundary
    }
    #[must_use]
    pub const fn clippy_force(&self) -> &ClippyForceCfg {
        &self.clippy_force
    }
    #[must_use]
    pub const fn tcb(&self) -> &TcbCfg {
        &self.tcb
    }
    #[must_use]
    pub const fn cohesion(&self) -> &CohesionCfg {
        &self.cohesion
    }
    #[must_use]
    pub const fn rust_antipatterns(&self) -> &RustAntipatternsCfg {
        &self.rust_antipatterns
    }
    #[must_use]
    pub const fn reward_hacking(&self) -> &RewardHackingCfg {
        &self.reward_hacking
    }
    #[must_use]
    pub const fn mermaid(&self) -> &MermaidCfg {
        &self.mermaid
    }
    #[must_use]
    pub const fn slm_sidecar(&self) -> &SlmSidecarCfg {
        &self.slm_sidecar
    }
    pub const fn slm_sidecar_mut(&mut self) -> &mut SlmSidecarCfg {
        &mut self.slm_sidecar
    }
    #[must_use]
    pub const fn frontier_packet(&self) -> &FrontierPacketCfg {
        &self.frontier_packet
    }
    #[must_use]
    pub const fn mutation(&self) -> &MutationCfg {
        &self.mutation
    }
    pub fn allow_tcb_module(&mut self, module: impl Into<String>) {
        self.tcb.allowed_modules.push(module.into());
    }
    #[must_use]
    pub fn from_boundaries_policy(policy: &BoundariesPolicy) -> Self {
        let mut tcb = TcbCfg::default();
        let layers = policy
            .zones
            .iter()
            .map(|z| {
                if z.allow_unsafe {
                    tcb.allowed_crates.extend(z.crates.iter().cloned());
                    tcb.allowed_modules.extend(z.modules.iter().cloned());
                }
                RattleLayerConfig {
                    name: z.name.clone(),
                    crates: z.crates.clone(),
                    modules: z.modules.clone(),
                    allow_depends_on: z.allow_depends_on.clone(),
                    forbid_crates: z.forbid_crates.clone(),
                    allow_intra_layer: z.allow_intra_zone,
                    role: LayerRole::from_zone_profile(z.profile),
                }
            })
            .collect();
        let mut cohesion = CohesionCfg::default();
        if policy.allow_mod_rs {
            cohesion.banned_module_names.retain(|n| n != "mod");
        }
        Self {
            policy_mode: policy.policy_mode,
            layers,
            tcb,
            cohesion,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn to_boundaries_policy(&self) -> BoundariesPolicy {
        let allowed_crates: BTreeSet<&str> =
            self.tcb.allowed_crates.iter().map(String::as_str).collect();
        let allowed_mods: BTreeSet<&str> = self
            .tcb
            .allowed_modules
            .iter()
            .map(String::as_str)
            .collect();
        let zones = self
            .layers
            .iter()
            .map(|l| ZoneConfig {
                name: l.name.clone(),
                profile: l.role.to_zone_profile(),
                modules: l.modules.clone(),
                crates: l.crates.clone(),
                allow_depends_on: l.allow_depends_on.clone(),
                forbid_crates: l.forbid_crates.clone(),
                allow_intra_zone: l.allow_intra_layer,
                allow_unsafe: l.crates.iter().any(|c| allowed_crates.contains(c.as_str()))
                    || l.modules.iter().any(|m| allowed_mods.contains(m.as_str())),
            })
            .collect();
        BoundariesPolicy {
            policy_mode: self.policy_mode,
            allow_prelude_glob: true,
            allow_mod_rs: !self.cohesion.banned_module_names.iter().any(|n| n == "mod"),
            receipt_extra_globs: vec!["templates/**".to_owned(), "specs/**/*.mmd".to_owned()],
            zones,
            decisions: Vec::new(),
            waivers: Vec::new(),
            zone_governance: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn layer_for_module(
        &self,
        crate_name: &str,
        module_stem: &str,
    ) -> Option<&RattleLayerConfig> {
        self.layers
            .iter()
            .find(|l| {
                l.crates
                    .iter()
                    .any(|c| c == crate_name || c.replace('-', "_") == crate_name.replace('-', "_"))
            })
            .or_else(|| {
                self.layers
                    .iter()
                    .find(|l| l.modules.iter().any(|m| m == module_stem))
            })
    }

    #[must_use]
    pub fn is_tcb_path(&self, rel_path: &str, crate_name: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if self
            .tcb
            .allowed_crates
            .iter()
            .any(|c| c == crate_name || c.replace('-', "_") == crate_name.replace('-', "_"))
        {
            return true;
        }
        let stem = path_to_mod_key(&norm);
        self.tcb.allowed_modules.iter().any(|m| {
            let trimmed = m.split_once("::").map_or(m.as_str(), |(_, rest)| rest);
            stem == trimmed || stem.starts_with(&format!("{trimmed}::"))
        })
    }

    #[must_use]
    pub fn is_init_tcb_path(&self, rel_path: &str) -> bool {
        let stem = path_to_mod_key(&normalize_rel_path(rel_path));
        self.tcb.init_modules.iter().any(|m| {
            let trimmed = m.split_once("::").map_or(m.as_str(), |(_, rest)| rest);
            stem == trimmed || stem.starts_with(&format!("{trimmed}::"))
        })
    }
}

pub fn parse_rattle_gate_toml(raw: &str) -> Result<RattleGateConfig, PolicyError> {
    let mut table: Table = toml::from_str(raw)?;
    if let Some(tb) = table
        .get_mut("trust_boundary")
        .and_then(toml::Value::as_table_mut)
        && let Some(val) = tb.remove("reject_env_rustflags_relaxation")
        && val.as_bool() != Some(true)
    {
        return Err(PolicyError::InvalidPolicy(
            "trust_boundary.reject_env_rustflags_relaxation must be true (cannot disable)"
                .to_owned(),
        ));
    }
    let test_allowances = extract_clippy_test_allowances(&mut table)?;
    let mut cfg: RattleGateConfig = table.try_into()?;
    cfg.clippy_force.test_allowances = test_allowances;
    if let Some(kwargs) = &cfg.slm_sidecar.chat_template_kwargs {
        cfg.slm_sidecar.enable_thinking = kwargs.enable_thinking;
        cfg.slm_sidecar.reasoning_effort = kwargs.reasoning_effort.clone();
    }
    validate_slm_and_packet_cfg(&cfg)?;
    Ok(cfg)
}

fn extract_clippy_test_allowances(table: &mut Table) -> Result<ClippyTestAllowances, PolicyError> {
    let mut allowances = ClippyTestAllowances::default();
    let Some(cf) = table
        .get_mut("clippy_force")
        .and_then(toml::Value::as_table_mut)
    else {
        return Ok(allowances);
    };
    for (key, bit) in [
        ("allow_unwrap_in_tests", ClippyTestAllowances::UNWRAP),
        ("allow_expect_in_tests", ClippyTestAllowances::EXPECT),
        ("allow_panic_in_tests", ClippyTestAllowances::PANIC),
        (
            "allow_indexing_slicing_in_tests",
            ClippyTestAllowances::INDEXING,
        ),
    ] {
        if let Some(val) = cf.remove(key) {
            let Some(enabled) = val.as_bool() else {
                return Err(PolicyError::InvalidPolicy(format!(
                    "clippy_force.{key} must be a boolean"
                )));
            };
            allowances.set_flag(bit, enabled);
        }
    }
    Ok(allowances)
}

fn validate_slm_and_packet_cfg(cfg: &RattleGateConfig) -> Result<(), PolicyError> {
    let slm = &cfg.slm_sidecar;
    if slm.max_slice_lines == 0 || slm.max_slice_lines > 80 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_slice_lines must be within 1..=80".to_owned(),
        ));
    }
    if slm.min_slice_lines == 0 || slm.min_slice_lines > slm.max_slice_lines {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.min_slice_lines must be within 1..=max_slice_lines".to_owned(),
        ));
    }
    if !(512..=524_288).contains(&slm.context_size) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.context_size must be within 512..=524288".to_owned(),
        ));
    }
    validate_reasoning_budget(slm)?;
    if slm.max_slices_per_audit == 0 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_slices_per_audit must be >= 1".to_owned(),
        ));
    }
    if slm.max_diff_scout_slices > 64 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_diff_scout_slices must be within 0..=64".to_owned(),
        ));
    }
    if !(20..=240).contains(&slm.diff_scout_max_lines) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.diff_scout_max_lines must be within 20..=240".to_owned(),
        ));
    }
    if !slm.diff_scout_confidence_threshold.is_finite()
        || slm.diff_scout_confidence_threshold <= 0.0
        || slm.diff_scout_confidence_threshold > 1.0
    {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.diff_scout_confidence_threshold must be finite within (0.0, 1.0]"
                .to_owned(),
        ));
    }
    if slm.max_linked_context_lines > 400 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_linked_context_lines must be within 0..=400".to_owned(),
        ));
    }
    if slm.max_test_scout_slices > 16 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_test_scout_slices must be within 0..=16".to_owned(),
        ));
    }
    if slm.max_input_tokens < 512 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_input_tokens must be >= 512".to_owned(),
        ));
    }
    if !slm.temperature.is_finite() || !(0.0..=2.0).contains(&slm.temperature) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.temperature must be finite within 0.0..=2.0".to_owned(),
        ));
    }
    if !slm.top_p.is_finite() || slm.top_p <= 0.0 || slm.top_p > 1.0 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.top_p must be finite within (0.0, 1.0]".to_owned(),
        ));
    }
    if !slm.repeat_penalty.is_finite() || !(0.5..=2.0).contains(&slm.repeat_penalty) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.repeat_penalty must be finite within 0.5..=2.0".to_owned(),
        ));
    }
    if !cfg.mutation.timeout_multiplier.is_finite()
        || !(0.1..=100.0).contains(&cfg.mutation.timeout_multiplier)
    {
        return Err(PolicyError::InvalidPolicy(
            "mutation.timeout_multiplier must be finite within 0.1..=100.0".to_owned(),
        ));
    }
    if cfg.frontier_packet.max_packet_tokens < 512 {
        return Err(PolicyError::InvalidPolicy(
            "frontier_packet.max_packet_tokens must be >= 512".to_owned(),
        ));
    }
    let formats = &cfg.frontier_packet.output_formats;
    if formats.is_empty()
        || !formats
            .iter()
            .all(|f| matches!(f.to_ascii_lowercase().as_str(), "json" | "markdown" | "md"))
    {
        return Err(PolicyError::InvalidPolicy(
            "frontier_packet.output_formats must be non-empty subset of [\"json\", \"markdown\"]"
                .to_owned(),
        ));
    }
    let esc = slm.escalation_confidence_threshold;
    let tcb_conf = slm.tcb_soundness_confidence_min;
    if !esc.is_finite() || !(0.0..=1.0).contains(&esc) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.escalation_confidence_threshold must be finite within 0.0..=1.0"
                .to_owned(),
        ));
    }
    if !tcb_conf.is_finite() || !(0.0..=1.0).contains(&tcb_conf) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.tcb_soundness_confidence_min must be finite within 0.0..=1.0".to_owned(),
        ));
    }
    Ok(())
}

pub fn load_rattle_config(
    root: &Path,
    explicit_cfg: Option<&Path>,
    pkgs: &[PackageTargetSummary],
) -> Result<RattleGateConfig, PolicyError> {
    if let Some(cfg_path) = explicit_cfg {
        if !cfg_path.is_file() {
            return Err(PolicyError::MissingExplicitConfig(cfg_path.to_path_buf()));
        }
        let raw = std::fs::read_to_string(cfg_path).map_err(|source| PolicyError::Io {
            path: cfg_path.to_path_buf(),
            source,
        })?;
        let is_legacy = cfg_path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("boundaries.toml"));
        return if is_legacy {
            Ok(RattleGateConfig::from_boundaries_policy(
                &parse_boundaries_toml(&raw)?,
            ))
        } else {
            parse_rattle_gate_toml(&raw)
        };
    }
    let rattle_path = root.join("rattle-gate.toml");
    if rattle_path.is_file() {
        let raw = std::fs::read_to_string(&rattle_path).map_err(|source| PolicyError::Io {
            path: rattle_path,
            source,
        })?;
        let cfg = parse_rattle_gate_toml(&raw)?;
        return Ok(cfg);
    }
    let legacy_path = root.join("boundaries.toml");
    if legacy_path.is_file() {
        let raw = std::fs::read_to_string(&legacy_path).map_err(|source| PolicyError::Io {
            path: legacy_path,
            source,
        })?;
        let mut cfg = RattleGateConfig::from_boundaries_policy(&parse_boundaries_toml(&raw)?);
        cfg.workspace.legacy_alias = Some("boundaries.toml".to_owned());
        return Ok(cfg);
    }
    Ok(RattleGateConfig::from_boundaries_policy(
        &synthesize_zero_config(pkgs),
    ))
}

fn validate_reasoning_budget(slm: &SlmSidecarCfg) -> Result<(), PolicyError> {
    if !(-1..=65_536).contains(&slm.reasoning_budget) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.reasoning_budget must be within -1..=65536".to_owned(),
        ));
    }
    if slm.max_completion_tokens == 0 || slm.tcb_max_completion_tokens == 0 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar completion token caps must be >= 1".to_owned(),
        ));
    }
    if !slm.enable_thinking || !slm.tcb_enable_thinking {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar thinking cannot be disabled; reasoning is locked to xhigh".to_owned(),
        ));
    }
    if slm.reasoning_effort != REQUIRED_REASONING_EFFORT {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.reasoning_effort must be \"xhigh\"".to_owned(),
        ));
    }
    if !(256..=8_192).contains(&slm.fit_target_mib) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.fit_target_mib must be within 256..=8192".to_owned(),
        ));
    }
    if slm.reasoning_budget == 0 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.reasoning_budget cannot be 0 under mandatory xhigh reasoning".to_owned(),
        ));
    }
    if slm.reasoning_budget < 0 {
        return Ok(());
    }
    let budget = usize::try_from(slm.reasoning_budget).unwrap_or(usize::MAX);
    if slm.tcb_enable_thinking && budget >= slm.tcb_max_completion_tokens {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.reasoning_budget must be < tcb_max_completion_tokens when tcb_enable_thinking = true".to_owned(),
        ));
    }
    if slm.enable_thinking && budget >= slm.max_completion_tokens {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.reasoning_budget must be < max_completion_tokens when enable_thinking = true".to_owned(),
        ));
    }
    Ok(())
}

fn path_to_mod_key(norm: &str) -> String {
    let tail = norm
        .split_once("/src/")
        .map_or_else(|| norm.strip_prefix("src/").unwrap_or(norm), |(_, t)| t);
    tail.strip_suffix(".rs").unwrap_or(tail).replace('/', "::")
}
