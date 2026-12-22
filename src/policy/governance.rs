use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    BoundariesPolicy, Diagnostic, PolicyError, PolicyMode, Severity, ZoneConfig, ZoneIoMode,
    ZoneProfile, default_receipt_extra_globs, default_true, normalize_rel_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZoneLockMode {
    #[default]
    Mutable,
    Frozen,
}

impl ZoneLockMode {
    #[must_use]
    pub const fn is_frozen(self) -> bool {
        matches!(self, Self::Frozen)
    }
}

impl Serialize for ZoneLockMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(self.is_frozen())
    }
}

impl<'de> Deserialize<'de> for ZoneLockMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let frozen = bool::deserialize(deserializer)?;
        Ok(if frozen { Self::Frozen } else { Self::Mutable })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ZoneGovernance {
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub decisions: Vec<String>,
    #[serde(default)]
    pub forbid_reasons: BTreeMap<String, String>,
    #[serde(default, rename = "frozen")]
    pub lock_mode: ZoneLockMode,
    #[serde(default)]
    pub sans_io: ZoneIoMode,
}

impl ZoneGovernance {
    fn is_empty(&self) -> bool {
        self.rationale.is_none()
            && self.decisions.is_empty()
            && self.forbid_reasons.is_empty()
            && !self.lock_mode.is_frozen()
            && !self.sans_io.is_sans_io()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionConfig {
    pub id: String,
    pub statement: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub rejected: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverConfig {
    pub id: String,
    pub rule: String,
    pub scope: String,
    pub reason: String,
    #[serde(default)]
    pub expires: Option<String>,
}

#[derive(Deserialize)]
struct RawZoneToml {
    name: String,
    profile: ZoneProfile,
    #[serde(default)]
    modules: Vec<String>,
    #[serde(default)]
    crates: Vec<String>,
    #[serde(default)]
    allow_depends_on: Vec<String>,
    #[serde(default)]
    forbid_crates: Vec<String>,
    #[serde(default = "default_true")]
    allow_intra_zone: bool,
    #[serde(default)]
    allow_unsafe: bool,
    #[serde(default)]
    rationale: Option<String>,
    #[serde(default)]
    decisions: Vec<String>,
    #[serde(default)]
    forbid_reasons: BTreeMap<String, String>,
    #[serde(default, rename = "frozen")]
    lock_mode: ZoneLockMode,
    #[serde(default)]
    sans_io: ZoneIoMode,
}

#[derive(Deserialize)]
struct RawBoundariesToml {
    #[serde(default = "default_true")]
    allow_prelude_glob: bool,
    #[serde(default)]
    allow_mod_rs: bool,
    #[serde(default = "default_receipt_extra_globs")]
    receipt_extra_globs: Vec<String>,
    #[serde(default)]
    zones: Vec<RawZoneToml>,
    #[serde(default)]
    decisions: Vec<DecisionConfig>,
    #[serde(default)]
    waivers: Vec<WaiverConfig>,
    #[serde(default)]
    zone_governance: BTreeMap<String, ZoneGovernance>,
}

pub(super) fn parse_raw_boundaries_toml(raw: &str) -> Result<BoundariesPolicy, PolicyError> {
    let raw_doc: RawBoundariesToml = toml::from_str(raw)?;
    let mut zones = Vec::with_capacity(raw_doc.zones.len());
    let mut zone_governance = raw_doc.zone_governance;

    for rz in raw_doc.zones {
        if rz.allow_unsafe && (!rz.modules.is_empty() || rz.crates.is_empty()) {
            return Err(PolicyError::InvalidPolicy(format!(
                "zone `{}` sets `allow_unsafe = true`, which is only allowed on crate-level `crates = [...]` zones (module-level `modules = [...]` is forbidden)",
                rz.name
            )));
        }
        let gov = ZoneGovernance {
            rationale: rz.rationale,
            decisions: rz.decisions,
            forbid_reasons: rz.forbid_reasons,
            lock_mode: rz.lock_mode,
            sans_io: rz.sans_io,
        };
        if !gov.is_empty() {
            zone_governance.insert(rz.name.clone(), gov);
        }
        zones.push(ZoneConfig {
            name: rz.name,
            profile: rz.profile,
            modules: rz.modules,
            crates: rz.crates,
            allow_depends_on: rz.allow_depends_on,
            forbid_crates: rz.forbid_crates,
            allow_intra_zone: rz.allow_intra_zone,
            allow_unsafe: rz.allow_unsafe,
        });
    }

    let policy = BoundariesPolicy {
        policy_mode: PolicyMode::Explicit,
        allow_prelude_glob: raw_doc.allow_prelude_glob,
        allow_mod_rs: raw_doc.allow_mod_rs,
        receipt_extra_globs: raw_doc.receipt_extra_globs,
        zones,
        decisions: raw_doc.decisions,
        waivers: raw_doc.waivers,
        zone_governance,
    };
    validate_governance(&policy)?;
    Ok(policy)
}

fn validate_governance(policy: &BoundariesPolicy) -> Result<(), PolicyError> {
    let mut decision_ids = BTreeSet::new();
    for decision in &policy.decisions {
        let id = decision.id.trim();
        if id.is_empty() {
            return Err(PolicyError::InvalidPolicy(
                "[[decisions]] entry requires a non-empty `id`".to_owned(),
            ));
        }
        if decision.statement.trim().is_empty() {
            return Err(PolicyError::InvalidPolicy(format!(
                "decision `{id}` requires a non-empty `statement`"
            )));
        }
        if !decision_ids.insert(id) {
            return Err(PolicyError::InvalidPolicy(format!(
                "duplicate decision id `{id}`"
            )));
        }
    }

    for (zone_name, gov) in &policy.zone_governance {
        for dec_ref in &gov.decisions {
            if !decision_ids.contains(dec_ref.as_str()) {
                return Err(PolicyError::InvalidPolicy(format!(
                    "zone `{zone_name}` references unknown decision `{dec_ref}`"
                )));
            }
        }
    }

    let mut waiver_ids = BTreeSet::new();
    for waiver in &policy.waivers {
        let id = waiver.id.trim();
        if id.is_empty() {
            return Err(PolicyError::InvalidPolicy(
                "[[waivers]] entry requires a non-empty `id`".to_owned(),
            ));
        }
        if !waiver_ids.insert(id) {
            return Err(PolicyError::InvalidPolicy(format!(
                "duplicate waiver id `{id}`"
            )));
        }
        if waiver.rule.trim().is_empty() || waiver.reason.trim().is_empty() {
            return Err(PolicyError::InvalidPolicy(format!(
                "waiver `{id}` requires non-empty `rule` and `reason`"
            )));
        }
        if let Err(err) = globset::Glob::new(&waiver.scope) {
            return Err(PolicyError::InvalidPolicy(format!(
                "waiver `{id}` has invalid scope glob `{}`: {err}",
                waiver.scope
            )));
        }
        if let Some(exp) = &waiver.expires
            && parse_ymd_date(exp).is_none()
        {
            return Err(PolicyError::InvalidPolicy(format!(
                "waiver `{id}` has invalid `expires` date `{exp}` (expected YYYY-MM-DD)"
            )));
        }
    }
    Ok(())
}

fn parse_ymd_date(raw: &str) -> Option<(u32, u8, u8)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let year: u32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

#[must_use]
pub fn today_ymd_utc() -> Option<(u32, u8, u8)> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = i64::try_from(secs / 86_400).ok()?;
    Some(civil_from_days(days))
}

fn civil_from_days(z: i64) -> (u32, u8, u8) {
    // [Domain Why]: Howard Hinnant civil-from-days algorithm avoids external date crates.
    let shifted = z + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let doe = shifted - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let adj_year = year + i64::from(month <= 2);
    (
        u32::try_from(adj_year).unwrap_or(1970),
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}

#[must_use]
pub fn is_waiver_expired(waiver: &WaiverConfig, today: Option<(u32, u8, u8)>) -> bool {
    let (Some(exp_str), Some(now)) = (&waiver.expires, today) else {
        return false;
    };
    parse_ymd_date(exp_str).is_some_and(|exp| exp < now)
}

#[must_use]
pub fn diagnostic_subkind(diag: &Diagnostic) -> Option<&str> {
    let key = diag.baseline_key.as_deref()?;
    let rest = key
        .strip_prefix(&diag.rule_id)
        .and_then(|tail| tail.strip_prefix(':'))?;
    let norm = normalize_rel_path(&diag.file);
    let file_suffix = format!("::{norm}");
    Some(rest.strip_suffix(&file_suffix).unwrap_or(rest))
}

#[must_use]
pub fn waiver_matches_target(
    waiver: &WaiverConfig,
    rule_id: &str,
    subkind: Option<&str>,
    rel_file: &str,
) -> bool {
    let rule_matched = if let Some((w_rule, w_sub)) = waiver.rule.split_once(':') {
        w_rule == rule_id
            && subkind.is_some_and(|sk| {
                sk == w_sub || sk.strip_prefix(w_sub).is_some_and(|t| t.starts_with(':'))
            })
    } else {
        waiver.rule == rule_id
    };
    if !rule_matched {
        return false;
    }
    let norm = normalize_rel_path(rel_file);
    globset::Glob::new(&waiver.scope).is_ok_and(|g| g.compile_matcher().is_match(norm))
}

#[must_use]
pub fn waiver_matches_diagnostic(waiver: &WaiverConfig, diag: &Diagnostic) -> bool {
    waiver_matches_target(waiver, &diag.rule_id, diagnostic_subkind(diag), &diag.file)
}

#[must_use]
pub fn waiver_matches(waiver: &WaiverConfig, rule_id: &str, rel_file: &str) -> bool {
    waiver_matches_target(waiver, rule_id, None, rel_file)
}

#[must_use]
pub fn apply_policy_waivers(
    waivers: &[WaiverConfig],
    diagnostics: Vec<Diagnostic>,
    today: Option<(u32, u8, u8)>,
) -> Vec<Diagnostic> {
    if waivers.is_empty() {
        return diagnostics;
    }
    let mut active = Vec::new();
    let mut expired_diags = Vec::new();
    for waiver in waivers {
        if is_waiver_expired(waiver, today) {
            let exp_label = waiver.expires.as_deref().unwrap_or("unknown");
            expired_diags.push(Diagnostic {
                rule_id: "WAIVER-EXPIRED".to_owned(),
                severity: Severity::Error,
                file: "boundaries.toml".to_owned(),
                line: 1,
                message: format!(
                    "waiver `{}` for `{}` (`{}`) expired on {exp_label} (reason: {})",
                    waiver.id, waiver.rule, waiver.scope, waiver.reason
                ),
                baseline_key: None,
            });
        } else {
            active.push(waiver);
        }
    }

    let mut out: Vec<Diagnostic> = diagnostics
        .into_iter()
        .filter(|diag| !active.iter().any(|w| waiver_matches_diagnostic(w, diag)))
        .collect();
    out.extend(expired_diags);
    out
}

#[must_use]
pub fn format_zone_why(
    policy: &BoundariesPolicy,
    zone: &ZoneConfig,
    forbidden_crate: Option<&str>,
) -> Option<String> {
    let gov = policy.zone_governance(&zone.name)?;
    let mut parts = Vec::new();
    if let Some(crate_name) = forbidden_crate
        && let Some(reason) = lookup_forbid_reason(&gov.forbid_reasons, crate_name)
    {
        parts.push(reason.to_owned());
    }
    if let Some(rat) = gov
        .rationale
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(rat.to_owned());
    }
    for dec_id in &gov.decisions {
        if let Some(dec) = policy.decisions.iter().find(|d| d.id == *dec_id) {
            let rat = dec.rationale.trim();
            if rat.is_empty() {
                parts.push(format!("{}: {}", dec.id, dec.statement));
            } else {
                parts.push(format!("{}: {} ({rat})", dec.id, dec.statement));
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn lookup_forbid_reason<'a>(
    reasons: &'a BTreeMap<String, String>,
    crate_name: &str,
) -> Option<&'a str> {
    if let Some(exact) = reasons.get(crate_name) {
        return Some(exact.as_str());
    }
    let normalized = crate_name.replace('-', "_");
    reasons
        .iter()
        .find(|(k, _)| k.replace('-', "_") == normalized)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    #[test]
    fn governance_parses_validates_decisions_and_enforces_waiver_expiry() {
        use super::{
            DecisionConfig, WaiverConfig, ZoneLockMode, apply_policy_waivers, civil_from_days,
            parse_ymd_date,
        };
        use crate::policy::{Diagnostic, Severity, parse_boundaries_toml};

        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(parse_ymd_date("2026-12-31"), Some((2026, 12, 31)));
        assert_eq!(parse_ymd_date("2026-13-01"), None);

        let raw = r#"
[[decisions]]
id = "no_ui"
statement = "Core stays UI-agnostic"
rationale = "Enables headless tests"

[[zones]]
name = "core"
profile = "application"
modules = ["core"]
frozen = true
rationale = "Frozen kernel"
decisions = ["no_ui"]

[[waivers]]
id = "temp_bridge"
rule = "ARCH-001"
scope = "src/legacy/**"
reason = "Step 2 migration"
expires = "2026-12-31"
"#;
        let pol = parse_boundaries_toml(raw).unwrap();
        assert!(pol.is_zone_frozen("core"));
        assert_eq!(
            pol.zone_governance("core").map(|g| g.lock_mode),
            Some(ZoneLockMode::Frozen)
        );
        assert_eq!(pol.decisions.len(), 1);
        assert_eq!(pol.waivers.len(), 1);

        let bad_ref = r#"
[[zones]]
name = "core"
profile = "application"
modules = ["core"]
decisions = ["missing_id"]
"#;
        assert!(parse_boundaries_toml(bad_ref).is_err());

        let diag = Diagnostic {
            rule_id: "ARCH-001".to_owned(),
            severity: Severity::Error,
            file: "src/legacy/foo.rs".to_owned(),
            line: 3,
            message: "bad dep".to_owned(),
            baseline_key: None,
        };
        let active_filtered =
            apply_policy_waivers(&pol.waivers, vec![diag.clone()], Some((2026, 12, 17)));
        assert_eq!(active_filtered.len(), 0);

        let expired = apply_policy_waivers(&pol.waivers, vec![diag], Some((2027, 1, 1)));
        assert_eq!(expired.len(), 2);
        assert!(expired.iter().any(|d| d.rule_id == "WAIVER-EXPIRED"));
        assert!(expired.iter().any(|d| d.rule_id == "ARCH-001"));
        let _unused = DecisionConfig {
            id: "a".to_owned(),
            statement: "b".to_owned(),
            rationale: String::new(),
            rejected: Vec::new(),
        };
        let _w = WaiverConfig {
            id: "w".to_owned(),
            rule: "ARCH-001".to_owned(),
            scope: "src/*".to_owned(),
            reason: "r".to_owned(),
            expires: None,
        };
    }
}
