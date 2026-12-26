mod baseline_test_lock;
mod hashing;

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::policy::{
    RATTLE_SCHEMA_VERSION, RattleDiagnostic, RattleExitCode, RattleGateConfig,
    check_cargo_toml_lock,
};
use crate::vcs::VcsBackend;
use crate::workspace::{self, AgentEnv, TerminalMode, WorkspacePaths};
use baseline_test_lock::check_baseline_tests_removed_or_bypassed;
pub(super) use hashing::sha256_file_checked;
use hashing::{check_hostile_env, collect_protected_hashes, collect_spec_hashes};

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

pub fn seal_trust_substrate_with_tty(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    agent_env: AgentEnv,
    terminal_mode: TerminalMode,
    approved_test_removals: &[String],
) -> Result<TrustLockDoc, String> {
    if agent_env.is_agent() || terminal_mode == TerminalMode::NonInteractive {
        return Err(
            "trust-lock requires an interactive human operator TTY without agent env vars"
                .to_owned(),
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
    verify_trust_substrate_with_base(paths, vcs, cfg, "HEAD", dirty_files)
}

#[must_use]
pub fn verify_trust_substrate_with_base(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    base_ref: &str,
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
        check_missing_trust_lock(paths, vcs, cfg, base_ref, &mut out);
    }
    if cfg.trust_boundary().lock_cargo_lints && vcs.has_baseline(paths) {
        verify_dirty_cargo_manifests(paths, vcs, base_ref, dirty_files, &mut out);
    }
    if cfg.trust_boundary().lock_existing_tests && vcs.has_baseline(paths) {
        let approved = lock_opt.as_ref().map(|l| &l.approved_test_removals);
        verify_baseline_tests_against(paths, vcs, base_ref, dirty_files, approved, &mut out);
    }
    out
}

fn check_missing_trust_lock(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    base_ref: &str,
    out: &mut Vec<RattleDiagnostic>,
) {
    let base_had_lock = match vcs.ref_file_contents(paths, base_ref, &cfg.workspace().lock_file) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(err) => {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: &cfg.workspace().lock_file,
                    line: 1,
                    message: format!("failed to verify trust lock presence in {base_ref}: {err}"),
                    fix: "ensure VCS baseline is readable before running verification",
                },
            );
            false
        }
    };
    let has_specs = if cfg.mermaid().require_locked_hash {
        match collect_spec_hashes(&paths.root, cfg) {
            Ok(map) => !map.is_empty(),
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: &cfg.mermaid().spec_dir,
                        line: 1,
                        message: format!("failed to scan specs directory: {err}"),
                        fix: "fix unreadable or symlinked spec files before verification",
                    },
                );
                false
            }
        }
    } else {
        false
    };
    if base_had_lock || has_specs {
        push_trust(
            out,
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

fn verify_baseline_tests_against(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
    approved: Option<&BTreeSet<String>>,
    out: &mut Vec<RattleDiagnostic>,
) {
    for rel in dirty_files {
        if !Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let before = match vcs.ref_file_contents(paths, base_ref, rel) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(err) => {
                push_trust(
                    out,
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
        let after = match std::fs::read_to_string(paths.root.join(rel)) {
            Ok(src) => src,
            Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!("failed to read modified test file: {err}"),
                        fix: "restore readable UTF-8 test file before verification",
                    },
                );
                continue;
            }
        };
        check_baseline_tests_removed_or_bypassed(rel, &before, &after, approved, out);
        if !after.is_empty() {
            out.extend(
                crate::graph::rattle_rules::check_baseline_test_monotonicity(rel, &before, &after),
            );
        }
    }
}

fn verify_locked_hashes(root: &Path, lock: &TrustLockDoc, out: &mut Vec<RattleDiagnostic>) {
    for (rel, expected_hash) in &lock.file_hashes {
        match sha256_file_checked(root, &root.join(rel)) {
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
            Err(err) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!("locked trust substrate file invalid or unreadable: {err}"),
                    fix: "restore protected regular file from baseline",
                },
            ),
        }
    }
    for (spec_rel, expected_hash) in &lock.locked_specs {
        match sha256_file_checked(root, &root.join(spec_rel)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: spec_rel,
                    line: 1,
                    message: format!("locked Mermaid spec modified: '{spec_rel}'"),
                    fix: "revert spec or re-verify via human 'spec-lock'",
                },
            ),
            Err(err) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: spec_rel,
                    line: 1,
                    message: format!("locked Mermaid spec invalid or deleted: {err}"),
                    fix: "restore regular spec file or re-verify via human 'spec-lock'",
                },
            ),
        }
    }
}

fn verify_dirty_cargo_manifests(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
    out: &mut Vec<RattleDiagnostic>,
) {
    for rel in dirty_files {
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        if !fname.eq_ignore_ascii_case("Cargo.toml") {
            continue;
        }
        let before = match vcs.ref_file_contents(paths, base_ref, rel) {
            Ok(b) => b,
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!(
                            "failed to read baseline Cargo.toml from {base_ref}: {err}"
                        ),
                        fix: "ensure VCS baseline is readable before verification",
                    },
                );
                continue;
            }
        };
        let after = match std::fs::read_to_string(paths.root.join(rel)) {
            Ok(src) => src,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if before.is_some() {
                    push_trust(
                        out,
                        TrustDiag {
                            rule_id: "RG-TRUST-001",
                            file: rel,
                            line: 1,
                            message: "locked Cargo.toml deleted relative to baseline".to_owned(),
                            fix: "restore Cargo.toml from baseline",
                        },
                    );
                }
                continue;
            }
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!("failed to read modified Cargo.toml: {err}"),
                        fix: "restore readable UTF-8 Cargo.toml before verification",
                    },
                );
                continue;
            }
        };
        if let Err(err) = check_cargo_toml_lock(before.as_deref(), &after) {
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

    #[test]
    fn trust_lock_enforces_tty_ci_agent_and_config_hardening() {
        use super::seal_trust_substrate_with_tty;
        use crate::compressor::clippy_force::render_snapshot_clippy_toml;
        use crate::policy::{PolicyError, RattleGateConfig, parse_rattle_gate_toml};
        use crate::workspace::{AgentEnv, TerminalMode, WorkspacePaths};
        use std::process::Command;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"tl_tty\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        for args in [
            vec!["init"],
            vec!["config", "user.email", "t@example.com"],
            vec!["config", "user.name", "t"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let st = Command::new("git")
                .args(&args)
                .current_dir(tmp.path())
                .status()
                .unwrap();
            assert!(st.success());
        }
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let cfg = RattleGateConfig::default();
        let non_tty = seal_trust_substrate_with_tty(
            &paths,
            &cfg,
            AgentEnv::new(false),
            TerminalMode::NonInteractive,
            &[],
        )
        .unwrap_err();
        assert!(non_tty.contains("interactive human operator TTY"));
        let agent = seal_trust_substrate_with_tty(
            &paths,
            &cfg,
            AgentEnv::new(true),
            TerminalMode::InteractiveTty,
            &[],
        )
        .unwrap_err();
        assert!(agent.contains("interactive human operator TTY"));
        let relax_err =
            parse_rattle_gate_toml("[trust_boundary]\nreject_env_rustflags_relaxation = false\n")
                .unwrap_err();
        assert!(matches!(relax_err, PolicyError::InvalidPolicy(_)));
        let strict_cfg =
            parse_rattle_gate_toml("[clippy_force]\nallow_unwrap_in_tests = false\n").unwrap();
        assert!(
            render_snapshot_clippy_toml(strict_cfg.clippy_force())
                .contains("allow-unwrap-in-tests = false")
        );
    }
}
