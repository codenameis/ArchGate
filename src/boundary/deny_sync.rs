use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use toml::Value;

use crate::policy::{self, BoundariesPolicy, Diagnostic, Severity};

const DENY_FILE: &str = "deny.toml";

pub(super) fn check_deny_toml_sync(root: &Path, policy: &BoundariesPolicy) -> Vec<Diagnostic> {
    let deny_path = root.join(DENY_FILE);
    if !deny_path.is_file() {
        return Vec::new();
    }
    let raw = match std::fs::read_to_string(&deny_path) {
        Ok(content) => content,
        Err(err) => {
            return vec![deny_sync_diag(
                "unreadable",
                format!("failed to read `{DENY_FILE}` for policy sync check: {err}"),
            )];
        }
    };
    let table: toml::Table = match toml::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            return vec![deny_sync_diag(
                "invalid_toml",
                format!("failed to parse `{DENY_FILE}` for policy sync check: {err}"),
            )];
        }
    };
    let denied_crates = extract_denied_crates(&table);
    let mut forbidden: BTreeMap<String, String> = BTreeMap::new();
    for zone in &policy.zones {
        for crate_name in &zone.forbid_crates {
            let trimmed = crate_name.trim();
            if !trimmed.is_empty() {
                forbidden
                    .entry(normalize_crate_key(trimmed))
                    .or_insert_with(|| trimmed.to_owned());
            }
        }
    }
    let mut out = Vec::new();
    for (norm, display_name) in forbidden {
        if !denied_crates.contains(&norm) {
            out.push(deny_sync_diag(
                &display_name,
                format!(
                    "crate `{display_name}` is in boundaries.toml forbid_crates but missing from `{DENY_FILE}` [bans].deny; add {{ crate = \"{display_name}\", wrappers = [...] }} to block transitive leaks"
                ),
            ));
        }
    }
    out
}

fn extract_denied_crates(table: &toml::Table) -> BTreeSet<String> {
    let mut denied = BTreeSet::new();
    let Some(entries) = table
        .get("bans")
        .and_then(Value::as_table)
        .and_then(|bans| bans.get("deny"))
        .and_then(Value::as_array)
    else {
        return denied;
    };
    for entry in entries {
        match entry {
            // [Domain Why]: Version-pinned bans (e.g. `sqlx@0.7` or `{ version = ... }`) do not
            // unconditionally block all versions transitively.
            Value::String(name) if !name.contains('@') => {
                denied.insert(normalize_crate_key(name));
            }
            Value::Table(tbl) if !tbl.contains_key("version") => {
                if let Some(name) = tbl
                    .get("crate")
                    .or_else(|| tbl.get("name"))
                    .and_then(Value::as_str)
                    && !name.contains('@')
                {
                    denied.insert(normalize_crate_key(name));
                }
            }
            _ => {}
        }
    }
    denied
}

fn normalize_crate_key(raw: &str) -> String {
    raw.trim().replace('-', "_")
}

fn deny_sync_diag(subkind: &str, message: String) -> Diagnostic {
    Diagnostic {
        rule_id: "ARCH-DENY-SYNC".to_owned(),
        severity: Severity::Warning,
        file: DENY_FILE.to_owned(),
        line: 1,
        message,
        baseline_key: Some(policy::boundary_key("ARCH-DENY-SYNC", subkind, DENY_FILE)),
    }
}

#[cfg(test)]
mod tests {
    use super::check_deny_toml_sync;
    use crate::policy::{BoundariesPolicy, ZoneConfig, ZoneProfile};
    use tempfile::TempDir;

    fn policy_with_forbid(crates: &[&str]) -> BoundariesPolicy {
        BoundariesPolicy {
            policy_mode: crate::policy::PolicyMode::default(),
            allow_prelude_glob: true,
            allow_mod_rs: false,
            receipt_extra_globs: Vec::new(),
            zones: vec![ZoneConfig {
                name: "domain".to_owned(),
                profile: ZoneProfile::DomainModel,
                modules: vec!["order".to_owned()],
                crates: Vec::new(),
                allow_depends_on: Vec::new(),
                forbid_crates: crates.iter().map(|s| (*s).to_owned()).collect(),
                allow_intra_zone: true,
                allow_unsafe: false,
            }],
            decisions: Vec::new(),
            waivers: Vec::new(),
            zone_governance: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn skips_when_deny_toml_absent_and_flags_missing_forbidden_crates() {
        let tmp = TempDir::new().unwrap();
        let pol = policy_with_forbid(&["sqlx", "reqwest-client"]);
        assert_eq!(check_deny_toml_sync(tmp.path(), &pol), Vec::new());

        std::fs::write(
            tmp.path().join("deny.toml"),
            "[bans]\ndeny = [\n  { crate = \"sqlx\", wrappers = [\"infra-db\"] },\n]\n",
        )
        .unwrap();
        let diags = check_deny_toml_sync(tmp.path(), &pol);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "ARCH-DENY-SYNC");
        assert!(diags[0].message.contains("reqwest-client"));
    }

    #[test]
    fn rejects_version_pinned_deny_dedups_hyphens_and_flags_invalid_toml() {
        let tmp = TempDir::new().unwrap();
        let pol = policy_with_forbid(&["sqlx", "serde_yaml", "serde-yaml"]);
        std::fs::write(
            tmp.path().join("deny.toml"),
            "[bans]\ndeny = [\"sqlx@0.7\", { name = \"serde-yaml\", version = \"=0.9.0\" }]\n",
        )
        .unwrap();
        let diags = check_deny_toml_sync(tmp.path(), &pol);
        assert_eq!(diags.len(), 2, "{diags:?}");
        assert!(diags.iter().any(|d| d.message.contains("sqlx")));
        assert!(diags.iter().any(|d| d.message.contains("serde_yaml")));

        std::fs::write(
            tmp.path().join("deny.toml"),
            "[bans]\ndeny = [\"sqlx\", { name = \"serde-yaml\" }]\n",
        )
        .unwrap();
        assert_eq!(check_deny_toml_sync(tmp.path(), &pol), Vec::new());

        std::fs::write(tmp.path().join("deny.toml"), "[bans\nbroken").unwrap();
        let err = check_deny_toml_sync(tmp.path(), &pol);
        assert_eq!(err.len(), 1);
        assert!(err[0].message.contains("failed to parse"));
    }
}
