use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use toml::Table;

use super::super::{
    BoundariesPolicy, PackageTargetSummary, PolicyError, ZoneConfig, normalize_rel_path,
    parse_boundaries_toml, synthesize_zero_config,
};
use super::{CohesionCfg, LayerRole, RattleGateConfig, RattleLayerConfig, TcbCfg};

impl RattleGateConfig {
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
            stem == trimmed
                || stem.starts_with(&format!("{trimmed}::"))
                || norm.contains(m.as_str())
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
    let table: Table = toml::from_str(raw)?;
    let cfg: RattleGateConfig = table.try_into()?;
    if cfg.slm_sidecar.max_slice_lines == 0 || cfg.slm_sidecar.max_slice_lines > 80 {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.max_slice_lines must be within 1..=80".to_owned(),
        ));
    }
    if !(512..=524_288).contains(&cfg.slm_sidecar.context_size) {
        return Err(PolicyError::InvalidPolicy(
            "slm_sidecar.context_size must be within 512..=524288".to_owned(),
        ));
    }
    Ok(cfg)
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
        return parse_rattle_gate_toml(&raw);
    }
    let legacy_path = root.join("boundaries.toml");
    if legacy_path.is_file() {
        let raw = std::fs::read_to_string(&legacy_path).map_err(|source| PolicyError::Io {
            path: legacy_path,
            source,
        })?;
        return Ok(RattleGateConfig::from_boundaries_policy(
            &parse_boundaries_toml(&raw)?,
        ));
    }
    Ok(RattleGateConfig::from_boundaries_policy(
        &synthesize_zero_config(pkgs),
    ))
}

fn path_to_mod_key(norm: &str) -> String {
    let tail = norm
        .split_once("/src/")
        .map_or_else(|| norm.strip_prefix("src/").unwrap_or(norm), |(_, t)| t);
    tail.strip_suffix(".rs").unwrap_or(tail).replace('/', "::")
}
