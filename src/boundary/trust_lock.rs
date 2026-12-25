mod baseline_test_lock;

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use globset::{Glob, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::policy::{
    RATTLE_SCHEMA_VERSION, RattleDiagnostic, RattleExitCode, RattleGateConfig,
    check_cargo_toml_lock, normalize_rel_path,
};
use crate::vcs::VcsBackend;
use crate::workspace::{self, AgentEnv, WorkspacePaths, encode_hex};
use baseline_test_lock::check_baseline_tests_removed_or_bypassed;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustLockDoc {
    pub schema_version: String,
    pub base_oid: String,
    pub file_hashes: BTreeMap<String, String>,
    pub locked_specs: BTreeMap<String, String>,
    #[serde(default)]
    pub approved_test_removals: BTreeSet<String>,
}

impl Default for TrustLockDoc {
    fn default() -> Self {
        Self {
            schema_version: RATTLE_SCHEMA_VERSION.to_owned(),
            base_oid: String::new(),
            file_hashes: BTreeMap::new(),
            locked_specs: BTreeMap::new(),
            approved_test_removals: BTreeSet::new(),
        }
    }
}

pub fn load_trust_lock(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<Option<TrustLockDoc>, String> {
    let lock_path = root.join(&cfg.workspace().lock_file);
    match std::fs::read_to_string(&lock_path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|err| format!("corrupt trust lock {}: {err}", lock_path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read trust lock {}: {err}",
            lock_path.display()
        )),
    }
}

pub fn save_trust_lock(
    root: &Path,
    cfg: &RattleGateConfig,
    doc: &TrustLockDoc,
) -> Result<(), String> {
    let lock_path = root.join(&cfg.workspace().lock_file);
    workspace::write_json_atomic(&lock_path, doc).map_err(|err| err.to_string())
}

pub fn seal_trust_substrate(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    agent_env: AgentEnv,
    approved_test_removals: &[String],
) -> Result<TrustLockDoc, String> {
    if agent_env.is_agent() {
        return Err(
            "trust-lock is forbidden in agent mode (human operator TTY required)".to_owned(),
        );
    }
    let existing = load_trust_lock(&paths.root, cfg)?.unwrap_or_default();
    let base_oid = paths.read_head_oid().map_err(|err| err.to_string())?;
    let file_hashes = collect_protected_hashes(&paths.root, cfg)?;
    let locked_specs = collect_spec_hashes(&paths.root, cfg)?;
    let mut removals = existing.approved_test_removals;
    for r in approved_test_removals {
        if !r.trim().is_empty() {
            removals.insert(r.trim().to_owned());
        }
    }
    let doc = TrustLockDoc {
        schema_version: RATTLE_SCHEMA_VERSION.to_owned(),
        base_oid,
        file_hashes,
        locked_specs,
        approved_test_removals: removals,
    };
    save_trust_lock(&paths.root, cfg, &doc)?;
    Ok(doc)
}

#[must_use]
pub fn verify_trust_substrate(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    dirty_files: &BTreeSet<String>,
) -> Vec<RattleDiagnostic> {
    let mut out = Vec::new();
    check_hostile_env(&mut out);

    let lock_opt = match load_trust_lock(&paths.root, cfg) {
        Ok(doc) => doc,
        Err(msg) => {
            push_trust(
                &mut out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: &cfg.workspace().lock_file,
                    line: 1,
                    message: msg,
                    fix: "re-seal trust substrate via human operator 'rattle-gate trust-lock'",
                },
            );
            return out;
        }
    };

    if let Some(lock) = &lock_opt {
        verify_locked_hashes(&paths.root, lock, &mut out);
    } else {
        let head_had_lock = vcs
            .head_file_contents(paths, &cfg.workspace().lock_file)
            .ok()
            .flatten()
            .is_some();
        let has_specs = cfg.mermaid().require_locked_hash
            && !collect_spec_hashes(&paths.root, cfg)
                .unwrap_or_default()
                .is_empty();
        if head_had_lock || has_specs {
            push_trust(
                &mut out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: &cfg.workspace().lock_file,
                    line: 1,
                    message:
                        "trust lock missing or deleted while protected specs or baseline lock exist"
                            .to_owned(),
                    fix: "restore .rattle-gate/trust.lock or re-seal via human operator 'archgate trust-lock'",
                },
            );
        }
    }
    if cfg.trust_boundary().lock_cargo_lints && vcs.has_baseline(paths) {
        verify_dirty_cargo_manifests(paths, vcs, dirty_files, &mut out);
    }
    if cfg.trust_boundary().lock_existing_tests && vcs.has_baseline(paths) {
        let approved = lock_opt.as_ref().map(|l| &l.approved_test_removals);
        for rel in dirty_files {
            if !Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            {
                continue;
            }
            let before = match vcs.head_file_contents(paths, rel) {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(err) => {
                    push_trust(
                        &mut out,
                        TrustDiag {
                            rule_id: "RG-TRUST-001",
                            file: rel,
                            line: 1,
                            message: format!("failed to read baseline test file from VCS: {err}"),
                            fix: "ensure VCS baseline is readable before running verification",
                        },
                    );
                    continue;
                }
            };
            let after = std::fs::read_to_string(paths.root.join(rel)).unwrap_or_default();
            check_baseline_tests_removed_or_bypassed(rel, &before, &after, approved, &mut out);
        }
    }
    out
}

fn verify_locked_hashes(root: &Path, lock: &TrustLockDoc, out: &mut Vec<RattleDiagnostic>) {
    for (rel, expected_hash) in &lock.file_hashes {
        match sha256_file(&root.join(rel)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!(
                        "locked trust substrate modified (sha256 mismatch on '{rel}')"
                    ),
                    fix: "revert protected file to locked baseline",
                },
            ),
            Err(_) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!("locked trust substrate file deleted or unreadable: '{rel}'"),
                    fix: "restore protected file from baseline",
                },
            ),
        }
    }
    for (spec_rel, expected_hash) in &lock.locked_specs {
        match sha256_file(&root.join(spec_rel)) {
            Ok(actual) if actual == *expected_hash => {}
            _ => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: spec_rel,
                    line: 1,
                    message: format!("locked Mermaid spec modified or deleted: '{spec_rel}'"),
                    fix: "revert spec or re-verify via human 'spec-lock'",
                },
            ),
        }
    }
}

fn verify_dirty_cargo_manifests(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    dirty_files: &BTreeSet<String>,
    out: &mut Vec<RattleDiagnostic>,
) {
    for rel in dirty_files {
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        if !fname.eq_ignore_ascii_case("Cargo.toml") {
            continue;
        }
        let before = vcs.head_file_contents(paths, rel).ok().flatten();
        let after = std::fs::read_to_string(paths.root.join(rel)).ok();
        if let Some(after_str) = after
            && let Err(err) = check_cargo_toml_lock(before.as_deref(), &after_str)
        {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!("locked Cargo.toml sections changed: {err}"),
                    fix: "revert Cargo.toml [lints]/[profile]/target flags",
                },
            );
        }
    }
}

fn check_hostile_env(out: &mut Vec<RattleDiagnostic>) {
    for (key, val) in std::env::vars() {
        let is_rustflags = key == "RUSTFLAGS"
            || key == "CARGO_ENCODED_RUSTFLAGS"
            || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"));
        if is_rustflags {
            let tokens: Vec<&str> = if key == "CARGO_ENCODED_RUSTFLAGS" {
                val.split('\x1f').collect()
            } else {
                val.split_whitespace().collect()
            };
            if tokens.iter().any(|t| is_lint_relaxing_flag(t)) {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: "<env>",
                        line: 1,
                        message: format!("hostile lint-relaxing flag detected in {key}"),
                        fix: "unset relaxing RUSTFLAGS before running verification",
                    },
                );
            }
        }
    }
    for key in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if std::env::var(key).is_ok_and(|v| !v.trim().is_empty()) {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: "<env>",
                    line: 1,
                    message: format!("unauthorized compiler wrapper set in {key}"),
                    fix: "unset compiler wrapper environment variable",
                },
            );
        }
    }
}

fn is_lint_relaxing_flag(tok: &str) -> bool {
    tok == "-A"
        || tok == "-W"
        || tok == "--allow"
        || tok.starts_with("--allow=")
        || tok == "--cap-lints"
        || tok.starts_with("--cap-lints=")
        || (tok.starts_with("-A")
            && tok.len() > 2
            && tok.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic))
        || (tok.starts_with("-W")
            && tok.len() > 2
            && tok.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic))
}

fn collect_protected_hashes(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<BTreeMap<String, String>, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in &cfg.trust_boundary().protected_globs {
        let glob = Glob::new(pat).map_err(|err| format!("invalid glob '{pat}': {err}"))?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|err| err.to_string())?;
    let mut out = BTreeMap::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name();
            !(e.depth() > 0
                && e.file_type().is_dir()
                && (n == ".git" || n == "target" || n == "models"))
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let norm = normalize_rel_path(&rel.to_string_lossy());
        if set.is_match(&norm) {
            out.insert(norm, sha256_file(entry.path())?);
        }
    }
    Ok(out)
}

fn collect_spec_hashes(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<BTreeMap<String, String>, String> {
    let spec_root = root.join(&cfg.mermaid().spec_dir);
    let mut out = BTreeMap::new();
    if !spec_root.is_dir() {
        return Ok(out);
    }
    for entry in WalkDir::new(spec_root).into_iter().flatten() {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("mmd"))
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            let norm = normalize_rel_path(&rel.to_string_lossy());
            out.insert(norm, sha256_file(entry.path())?);
        }
    }
    Ok(out)
}

pub(super) fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(encode_hex(&hasher.finalize()))
}

struct TrustDiag<'a> {
    rule_id: &'a str,
    file: &'a str,
    line: usize,
    message: String,
    fix: &'a str,
}

fn push_trust(out: &mut Vec<RattleDiagnostic>, diag: TrustDiag<'_>) {
    out.push(RattleDiagnostic {
        rule_id: diag.rule_id.to_owned(),
        exit_code: RattleExitCode::TrustViolation.code(),
        file: diag.file.to_owned(),
        line: diag.line.max(1),
        col: 1,
        message: diag.message,
        fix: diag.fix.to_owned(),
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn blocks_deleted_ignored_and_early_return_baseline_tests() {
        use super::check_baseline_tests_removed_or_bypassed;
        let before =
            "#[test]\nfn alpha() { assert_eq!(1, 1); }\n#[test]\nfn beta() { assert_eq!(2, 2); }\n";
        let after = "#[ignore]\n#[test]\nfn alpha() { return; }\n";
        let mut out = Vec::new();
        check_baseline_tests_removed_or_bypassed("tests/a.rs", before, after, None, &mut out);
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("beta"))
        );
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("disabled"))
        );
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("early return"))
        );
    }
}
