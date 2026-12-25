use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;

use super::BoundaryError;
use crate::graph::{WorkspaceGraph, rules};
use crate::policy::{self, Diagnostic, FileRole, Severity};
use crate::vcs::{VcsBackend, VcsError};
use crate::workspace::{LockPolicyFlags, WorkspacePaths};

pub(super) struct ScopeIntegrityInput<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) vcs: &'a VcsBackend,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) dirty_files: &'a BTreeSet<String>,
    pub(super) effective_locks: LockPolicyFlags,
    pub(super) check_all_ast_rules: bool,
}

pub(super) fn check_scope_and_integrity(
    input: &ScopeIntegrityInput<'_>,
) -> Result<Vec<Diagnostic>, VcsError> {
    let ScopeIntegrityInput {
        paths,
        vcs,
        graph,
        dirty_files,
        effective_locks,
        check_all_ast_rules,
    } = *input;
    let mut diagnostics = Vec::new();

    for (rel_path, analyzed) in &graph.files {
        let in_scope = check_all_ast_rules || dirty_files.contains(rel_path);
        if !in_scope {
            continue;
        }
        for v in &analyzed.summary.rule_violations {
            if v.rule_id == "SCOPE-002" && analyzed.role == FileRole::Prod {
                let sub = if v.subkind.is_empty() {
                    "prod_test_cheat"
                } else {
                    v.subkind.as_str()
                };
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-002".to_owned(),
                    severity: Severity::Error,
                    file: rel_path.clone(),
                    line: v.line,
                    message: v.message.clone(),
                    baseline_key: Some(policy::boundary_key("SCOPE-002", sub, rel_path)),
                });
            } else if v.rule_id.starts_with("FAKE-TEST-") {
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-002".to_owned(),
                    severity: Severity::Error,
                    file: rel_path.clone(),
                    line: v.line,
                    message: format!("{}: {}", v.rule_id, v.message),
                    baseline_key: Some(policy::boundary_key("SCOPE-002", &v.rule_id, rel_path)),
                });
            }
        }
    }

    let has_baseline =
        vcs.has_baseline(paths) && vcs.head_file_contents(paths, "Cargo.toml")?.is_some();
    if has_baseline && effective_locks.lock_tests {
        check_append_only_on_dirty(paths, vcs, dirty_files, &mut diagnostics)?;
    }

    if has_baseline && effective_locks.lock_config {
        check_config_locks_on_dirty(paths, vcs, dirty_files, &mut diagnostics)?;
    }

    Ok(diagnostics)
}

fn check_append_only_on_dirty(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    dirty_files: &BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), VcsError> {
    for rel in dirty_files {
        if !Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let before = vcs.head_file_contents(paths, rel)?;
        let after = read_optional_file(&paths.root.join(rel))?;
        let is_dedicated = crate::workspace::is_dedicated_test_file(rel);

        if before.is_none() && after.is_none() {
            continue;
        }
        let before_src = before.as_deref().unwrap_or("");
        let after_src = after.as_deref().unwrap_or("");

        match rules::check_append_only_tests(before_src, after_src, is_dedicated) {
            Ok(violations) => {
                for v in violations {
                    diagnostics.push(Diagnostic {
                        rule_id: "SCOPE-002".to_owned(),
                        severity: Severity::Error,
                        file: rel.clone(),
                        line: v.line,
                        message: format!("test lock violation ({}): {}", v.rule_id, v.message),
                        baseline_key: None,
                    });
                }
            }
            Err(err) => {
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-002".to_owned(),
                    severity: Severity::Error,
                    file: rel.clone(),
                    line: 1,
                    message: format!("failed to parse Rust file under test lock: {err}"),
                    baseline_key: None,
                });
            }
        }
    }
    Ok(())
}

fn check_config_locks_on_dirty(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    dirty_files: &BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), VcsError> {
    for rel in dirty_files {
        if policy::is_runtime_artifact(rel)
            || rel.eq_ignore_ascii_case(".agents/.state/audit_log.jsonl")
        {
            continue;
        }
        if policy::is_protected_path(rel) {
            diagnostics.push(Diagnostic {
                rule_id: "SCOPE-003".to_owned(),
                severity: Severity::Error,
                file: rel.clone(),
                line: 1,
                message: format!("protected configuration/harness file `{rel}` was modified"),
                baseline_key: None,
            });
            continue;
        }
        let file_name = rel.rsplit('/').next().unwrap_or(rel);
        if file_name.eq_ignore_ascii_case("Cargo.toml") {
            let before = vcs.head_file_contents(paths, rel)?;
            let Some(after) = read_optional_file(&paths.root.join(rel))? else {
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-003".to_owned(),
                    severity: Severity::Error,
                    file: rel.clone(),
                    line: 1,
                    message: format!("Cargo manifest `{rel}` was deleted"),
                    baseline_key: None,
                });
                continue;
            };
            if let Err(err) = policy::check_cargo_toml_lock(before.as_deref(), &after) {
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-003".to_owned(),
                    severity: Severity::Error,
                    file: rel.clone(),
                    line: 1,
                    message: format!("Cargo.toml structural lock violation: {err}"),
                    baseline_key: None,
                });
            }
        }
    }
    Ok(())
}

fn read_optional_file(path: &Path) -> Result<Option<String>, VcsError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VcsError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(super) fn enforce_scope_contract_or_cap(
    paths: &WorkspacePaths,
    dirty_files: &BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), BoundaryError> {
    if paths.scope_contract.is_file() {
        let current_head = paths.read_head_oid()?;
        let Ok(raw) = std::fs::read_to_string(&paths.scope_contract) else {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "failed to read scope_contract.json (fail-closed)".to_owned(),
            ));
            return Ok(());
        };
        let Ok(contract) = serde_json::from_str::<policy::ScopeContract>(&raw) else {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "scope_contract.json is corrupt (fail-closed)".to_owned(),
            ));
            return Ok(());
        };
        if contract.head_oid.trim().is_empty() || contract.head_oid != current_head {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                format!(
                    "scope_contract head_oid `{}` does not match current HEAD `{current_head}`",
                    contract.head_oid
                ),
            ));
            return Ok(());
        }
        if contract.allowed_files.iter().any(|p| p.contains('*')) {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "wildcard globs are forbidden in scope_contract allowed_files".to_owned(),
            ));
            return Ok(());
        }
        let allowed: BTreeSet<String> = contract
            .allowed_files
            .iter()
            .map(|p| policy::normalize_contract_entry(p))
            .collect();
        for dirty in dirty_files {
            if !allowed.contains(dirty) {
                diagnostics.push(scope001_diag(
                    dirty,
                    format!("dirty file `{dirty}` is outside scope_contract allowed_files"),
                ));
            }
        }
    } else if dirty_files.len() > 5 {
        diagnostics.push(scope001_diag(
            ".agents/.state/scope_contract.json",
            format!(
                "uncontracted dirty file count {} exceeds 5-file cap",
                dirty_files.len()
            ),
        ));
    }
    Ok(())
}

fn scope001_diag(file: &str, message: String) -> Diagnostic {
    Diagnostic {
        rule_id: "SCOPE-001".to_owned(),
        severity: Severity::Error,
        file: file.to_owned(),
        line: 1,
        message,
        baseline_key: None,
    }
}
