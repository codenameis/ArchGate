use thiserror::Error;
use toml::Table;

pub const RUNTIME_ARTIFACTS: [&str; 8] = [
    ".archgate/ast_cache.json",
    ".archgate/last_fail.log",
    ".archgate/stop_state.json",
    ".archgate/verified_receipt.json",
    ".rattle-gate/last_fail.log",
    ".rattle-gate/slm_audit.jsonl",
    ".rattle-gate/frontier_packet.json",
    ".rattle-gate/frontier_packet.md",
];

pub const BANNED_FILENAMES: [&str; 12] = [
    "mod.rs",
    "types.rs",
    "errors.rs",
    "traits.rs",
    "constants.rs",
    "utils.rs",
    "helpers.rs",
    "misc.rs",
    "manager.rs",
    "aux.rs",
    "ext.rs",
    "ops.rs",
];

const PROTECTED_EXACT_PATHS: [&str; 19] = [
    "AGENTS.md",
    "sgconfig.yml",
    "boundaries.toml",
    "rattle-gate.toml",
    "clippy.toml",
    ".clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "rust-toolchain",
    "rustfmt.toml",
    "justfile",
    ".config/nextest.toml",
    ".cargo/config.toml",
    ".cargo/config",
    ".cargo/mutants.toml",
    "mutants.toml",
    "build.rs",
    "Cargo.lock",
    ".github/CODEOWNERS",
];

const CONDITIONAL_AGENT_PATHS: [&str; 2] = [
    ".agents/.state/scope_contract.json",
    ".agents/.state/ESCALATION.json",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedPathKind {
    Unprotected,
    ConditionalAgentState,
    Protected,
}

#[derive(Debug, Error)]
pub enum CargoLockError {
    #[error("creating a new sub-crate Cargo.toml is blocked by Cargo structural lock")]
    NewManifestBlocked,
    #[error("invalid TOML in {side} Cargo.toml: {source}")]
    InvalidToml {
        side: &'static str,
        #[source]
        source: toml::de::Error,
    },
    #[error("locked Cargo.toml sections changed: {}", .0.join(", "))]
    LockedSectionsChanged(Vec<String>),
}

#[must_use]
pub fn is_runtime_artifact(rel_path: &str) -> bool {
    let norm = super::normalize_rel_path(rel_path);
    RUNTIME_ARTIFACTS
        .iter()
        .any(|artifact| norm.eq_ignore_ascii_case(artifact))
}

#[must_use]
pub fn classify_protected_path(rel_path: &str) -> ProtectedPathKind {
    let norm = super::normalize_rel_path(rel_path);
    if CONDITIONAL_AGENT_PATHS
        .iter()
        .any(|p| norm.eq_ignore_ascii_case(p))
    {
        return ProtectedPathKind::ConditionalAgentState;
    }

    if PROTECTED_EXACT_PATHS
        .iter()
        .any(|p| norm.eq_ignore_ascii_case(p))
    {
        return ProtectedPathKind::Protected;
    }

    let lower = norm.to_ascii_lowercase();
    if lower.starts_with(".agents/")
        || lower.starts_with(".ast-grep/")
        || lower.starts_with(".archgate/")
        || (lower.starts_with(".rattle-gate/") && !is_runtime_artifact(&norm))
        || lower.ends_with("/build.rs")
    {
        return ProtectedPathKind::Protected;
    }

    ProtectedPathKind::Unprotected
}

#[must_use]
pub fn is_protected_path(rel_path: &str) -> bool {
    classify_protected_path(rel_path) == ProtectedPathKind::Protected
}

const BANNED_SUFFIXES: [&str; 9] = [
    "_utils", "_helpers", "_common", "_types", "_misc", "_manager", "_aux", "_ext", "_ops",
];

#[must_use]
pub fn is_banned_module_stem(stem: &str, allow_mod_rs: bool) -> bool {
    let s = stem.to_ascii_lowercase();
    if matches!(s.as_str(), "lib" | "main" | "build") || (allow_mod_rs && s == "mod") {
        return false;
    }
    if matches!(
        s.as_str(),
        "mod"
            | "types"
            | "errors"
            | "traits"
            | "constants"
            | "utils"
            | "helpers"
            | "common"
            | "misc"
            | "manager"
            | "aux"
            | "ext"
            | "ops"
    ) {
        return true;
    }
    if BANNED_SUFFIXES.iter().any(|suf| s.ends_with(suf)) {
        return true;
    }
    is_numbered_chunk_stem(&s, "part") || is_numbered_chunk_stem(&s, "wave")
}

fn is_numbered_chunk_stem(stem: &str, tag: &str) -> bool {
    let is_chunk_tail = |tail: &str| {
        if tail.is_empty() {
            return true;
        }
        let digits = tail.strip_prefix('_').unwrap_or(tail);
        if tag == "wave" {
            digits.starts_with(|c: char| c.is_ascii_digit())
        } else {
            !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
        }
    };
    if let Some(tail) = stem.strip_prefix(tag)
        && is_chunk_tail(tail)
    {
        return true;
    }
    let marker = format!("_{tag}");
    stem.rsplit_once(&marker)
        .is_some_and(|(_, tail)| is_chunk_tail(tail))
}

#[must_use]
pub fn is_banned_filename_for_policy(rel_path: &str, allow_mod_rs: bool) -> bool {
    let norm = super::normalize_rel_path(rel_path);
    let Some(file_name) = norm.rsplit('/').next() else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".rs") else {
        return false;
    };
    if allow_mod_rs && stem == "mod" {
        return false;
    }
    is_banned_module_stem(stem, allow_mod_rs)
}

#[must_use]
pub fn is_banned_filename(rel_path: &str) -> bool {
    is_banned_filename_for_policy(rel_path, false)
}

pub fn check_cargo_toml_lock(
    before_opt: Option<&str>,
    after_str: &str,
) -> Result<(), CargoLockError> {
    let Some(before_str) = before_opt else {
        return Err(CargoLockError::NewManifestBlocked);
    };
    let before: Table =
        toml::from_str(before_str).map_err(|source| CargoLockError::InvalidToml {
            side: "before",
            source,
        })?;
    let after: Table = toml::from_str(after_str).map_err(|source| CargoLockError::InvalidToml {
        side: "after",
        source,
    })?;

    let mut changed = Vec::new();
    compare_top_level_keys(&before, &after, &mut changed);
    compare_table_subkeys(
        &before,
        &after,
        "workspace",
        &["lints", "members", "exclude", "dependencies", "package"],
        &mut changed,
    );
    compare_target_dependencies(&before, &after, &mut changed);
    compare_table_subkeys(
        &before,
        &after,
        "package",
        &[
            "build",
            "edition",
            "autotests",
            "autobins",
            "autoexamples",
            "autobenches",
            "links",
            "workspace",
        ],
        &mut changed,
    );
    compare_table_subkeys(
        &before,
        &after,
        "lib",
        &[
            "path",
            "test",
            "harness",
            "doctest",
            "proc-macro",
            "crate-type",
        ],
        &mut changed,
    );
    for section in ["bin", "test", "bench", "example"] {
        compare_target_array(&before, &after, section, &mut changed);
    }

    if changed.is_empty() {
        Ok(())
    } else {
        Err(CargoLockError::LockedSectionsChanged(changed))
    }
}

fn compare_top_level_keys(before: &Table, after: &Table, changed: &mut Vec<String>) {
    const LOCKED_TOP_KEYS: [&str; 8] = [
        "lints",
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "patch",
        "replace",
        "profile",
        "features",
    ];
    for key in LOCKED_TOP_KEYS {
        if before.get(key) != after.get(key) {
            changed.push(format!("[{key}]"));
        }
    }
}

fn compare_table_subkeys(
    before: &Table,
    after: &Table,
    section: &str,
    subkeys: &[&str],
    changed: &mut Vec<String>,
) {
    let before_tbl = before.get(section).and_then(toml::Value::as_table);
    let after_tbl = after.get(section).and_then(toml::Value::as_table);
    for key in subkeys {
        let lhs = before_tbl.and_then(|t| t.get(*key));
        let rhs = after_tbl.and_then(|t| t.get(*key));
        if lhs != rhs {
            changed.push(format!("{section}.{key}"));
        }
    }
}

fn compare_target_dependencies(before: &Table, after: &Table, changed: &mut Vec<String>) {
    let before_targets = before.get("target").and_then(toml::Value::as_table);
    let after_targets = after.get("target").and_then(toml::Value::as_table);

    let mut target_cfgs = std::collections::BTreeSet::new();
    if let Some(tbl) = before_targets {
        target_cfgs.extend(tbl.keys().cloned());
    }
    if let Some(tbl) = after_targets {
        target_cfgs.extend(tbl.keys().cloned());
    }

    for cfg in target_cfgs {
        let lhs_tbl = before_targets
            .and_then(|t| t.get(&cfg))
            .and_then(toml::Value::as_table);
        let rhs_tbl = after_targets
            .and_then(|t| t.get(&cfg))
            .and_then(toml::Value::as_table);
        for dep_kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let lhs = lhs_tbl.and_then(|t| t.get(dep_kind));
            let rhs = rhs_tbl.and_then(|t| t.get(dep_kind));
            if lhs != rhs {
                changed.push(format!("target.{cfg}.{dep_kind}"));
            }
        }
    }
}

fn project_target_entries(table: &Table, section: &str) -> Option<Vec<Table>> {
    let items = table.get(section)?.as_array()?;
    let mut projected = Vec::with_capacity(items.len());
    for item in items {
        let entry = item.as_table()?;
        let mut sub = Table::new();
        for key in [
            "name",
            "path",
            "test",
            "harness",
            "doctest",
            "proc-macro",
            "crate-type",
            "required-features",
        ] {
            if let Some(val) = entry.get(key) {
                sub.insert(key.to_owned(), val.clone());
            }
        }
        projected.push(sub);
    }
    Some(projected)
}

fn compare_target_array(before: &Table, after: &Table, section: &str, changed: &mut Vec<String>) {
    if before.contains_key(section) != after.contains_key(section) {
        changed.push(format!("[[{section}]]"));
        return;
    }
    if !before.contains_key(section) {
        return;
    }
    let lhs = project_target_entries(before, section);
    let rhs = project_target_entries(after, section);
    if lhs != rhs || lhs.is_none() {
        changed.push(format!("[[{section}]]"));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CargoLockError, ProtectedPathKind, check_cargo_toml_lock, classify_protected_path,
        is_banned_filename, is_runtime_artifact,
    };

    #[test]
    fn protected_paths_and_banned_names_normalize_slashes() {
        assert!(is_banned_filename(r"src\sub\utils.rs"));
        assert!(!is_banned_filename("src/sub/validator.rs"));
        assert!(is_runtime_artifact(r".\.\.archgate\last_fail.log"));
        assert_eq!(
            classify_protected_path(r".agents\.state\ESCALATION.json"),
            ProtectedPathKind::ConditionalAgentState
        );
        assert_eq!(
            classify_protected_path(".ast-grep/rules/rust.yml"),
            ProtectedPathKind::Protected
        );
    }

    #[test]
    fn malformed_cargo_toml_fails_closed() {
        let err = check_cargo_toml_lock(Some("[package]\nname='x'\n"), "not [ valid").unwrap_err();
        assert!(matches!(
            err,
            CargoLockError::InvalidToml { side: "after", .. }
        ));
    }

    #[test]
    fn w2_cargo_lock_blocks_required_features_workspace_package_and_replace() {
        let base_ws = "[workspace]\nmembers = [\"a\"]\n[workspace.package]\nedition = \"2024\"\n";
        let changed_ws =
            "[workspace]\nmembers = [\"a\"]\n[workspace.package]\nedition = \"2021\"\n";
        assert!(matches!(
            check_cargo_toml_lock(Some(base_ws), changed_ws).unwrap_err(),
            CargoLockError::LockedSectionsChanged(cols) if cols.contains(&"workspace.package".to_owned())
        ));

        let base_pkg =
            "[package]\nname = \"x\"\n[[test]]\nname = \"t\"\nrequired-features = [\"a\"]\n";
        let changed_pkg =
            "[package]\nname = \"x\"\n[[test]]\nname = \"t\"\nrequired-features = [\"b\"]\n";
        assert!(matches!(
            check_cargo_toml_lock(Some(base_pkg), changed_pkg).unwrap_err(),
            CargoLockError::LockedSectionsChanged(cols) if cols.contains(&"[[test]]".to_owned())
        ));

        let base_rep = "[package]\nname = \"x\"\n[replace]\n\"foo:0.1.0\" = { path = \"foo\" }\n";
        let changed_rep =
            "[package]\nname = \"x\"\n[replace]\n\"foo:0.1.0\" = { path = \"bar\" }\n";
        assert!(matches!(
            check_cargo_toml_lock(Some(base_rep), changed_rep).unwrap_err(),
            CargoLockError::LockedSectionsChanged(cols) if cols.contains(&"[replace]".to_owned())
        ));
    }
}
