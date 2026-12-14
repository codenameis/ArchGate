use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use thiserror::Error;

use crate::policy::{StopState, VerifiedReceipt};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

#[derive(Debug, Error)]
pub enum StopGateError {
    #[error("stop gate I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid glob pattern '{pattern}': {source}")]
    Glob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopFailure {
    pub rule_id: String,
    pub target: String,
    pub cause: String,
    pub detail: String,
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopCheckInput {
    pub receipt_extra_globs: Vec<String>,
    pub extra_dirty_files: BTreeSet<String>,
    pub pending_failures: Vec<StopFailure>,
    pub block_exit_code: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopDecision {
    Allow,
    Escalated(String),
    Block {
        exit_code: u8,
        rule: String,
        target: String,
        cause: String,
        detail: String,
        fix: String,
    },
}

#[derive(Debug, Deserialize)]
struct EscalationFile {
    failed_rule: String,
}

#[derive(Debug, Deserialize)]
struct AuditLine {
    head_oid: String,
    path: String,
}

pub(super) fn check_stop_escalation(
    paths: &WorkspacePaths,
) -> Result<Option<String>, StopGateError> {
    let stop_state = read_stop_state(&paths.stop_state)?;
    check_escalation_escape(&paths.escalation, &stop_state)
}

pub(super) fn evaluate_stop_gate(
    paths: &WorkspacePaths,
    input: &StopCheckInput,
) -> Result<StopDecision, StopGateError> {
    let mut stop_state = read_stop_state(&paths.stop_state)?;
    let current_head = paths.read_head_oid()?;

    if let Some(esc_rule) = check_escalation_escape(&paths.escalation, &stop_state)? {
        return Ok(StopDecision::Escalated(esc_rule));
    }

    let mut changed = read_audit_paths_for_head(&paths.audit_log, &current_head)?;
    changed.extend(input.extra_dirty_files.iter().cloned());

    let mut failures = input.pending_failures.clone();
    let mut current_tree = String::new();
    if has_receipt_tracked_change(&changed, &input.receipt_extra_globs)? {
        current_tree = paths.compute_tree_sha256(&input.receipt_extra_globs)?;
        if let Some(receipt_fail) = verify_receipt(&paths.verified_receipt, &current_tree)? {
            failures.push(receipt_fail);
        }
    }

    if failures.is_empty() {
        let reset = StopState {
            consecutive_failures: 0,
            last_head_oid: current_head,
            last_tree_sha256: current_tree,
            last_failed_rule: String::new(),
            escalated: false,
        };
        workspace::write_json_atomic(&paths.stop_state, &reset)?;
        return Ok(StopDecision::Allow);
    }

    let first = failures.first().cloned().unwrap_or_else(|| StopFailure {
        rule_id: "STOP-BLOCK".to_owned(),
        target: "workspace".to_owned(),
        cause: "verification failure".to_owned(),
        detail: String::new(),
        fix: "resolve errors and re-run verification".to_owned(),
    });

    let next_count = stop_state.consecutive_failures.saturating_add(1);
    stop_state.consecutive_failures = next_count;
    stop_state.last_head_oid = current_head;
    stop_state.last_tree_sha256 = current_tree;
    stop_state.last_failed_rule.clone_from(&first.rule_id);
    stop_state.escalated = false;
    workspace::write_json_atomic(&paths.stop_state, &stop_state)?;

    let detail = if first.detail.is_empty() {
        format!("retry {next_count}/3")
    } else {
        format!("{} (retry {next_count}/3)", first.detail)
    };
    let fix = if next_count >= 3 {
        format!(
            "{}; circuit breaker 3/3 reached — to escalate, write .agents/.state/ESCALATION.json with keys: failed_rule (\"{}\"), reproduction_command, observed, expected",
            first.fix, first.rule_id
        )
    } else {
        first.fix
    };

    Ok(StopDecision::Block {
        exit_code: input.block_exit_code,
        rule: first.rule_id,
        target: first.target,
        cause: first.cause,
        detail,
        fix,
    })
}

pub(super) fn read_stop_state(path: &Path) -> Result<StopState, StopGateError> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(serde_json::from_str(&raw)?),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(StopState::default()),
        Err(source) => Err(StopGateError::Io(source)),
    }
}

pub(super) fn read_audit_paths_for_head(
    audit_path: &Path,
    head_oid: &str,
) -> Result<BTreeSet<String>, StopGateError> {
    let raw = match std::fs::read_to_string(audit_path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(source) => return Err(StopGateError::Io(source)),
    };

    let complete = match raw.rfind('\n') {
        Some(idx) => raw.get(..=idx).unwrap_or(""),
        None => return Ok(BTreeSet::new()),
    };

    let mut paths = BTreeSet::new();
    for line in complete.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AuditLine>(trimmed)
            && rec.head_oid == head_oid
        {
            paths.insert(rec.path);
        }
    }
    Ok(paths)
}

fn check_escalation_escape(
    escalation_path: &Path,
    stop_state: &StopState,
) -> Result<Option<String>, StopGateError> {
    if stop_state.consecutive_failures < 3 || stop_state.last_failed_rule.trim().is_empty() {
        return Ok(None);
    }
    let raw = match std::fs::read_to_string(escalation_path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(StopGateError::Io(source)),
    };
    let Ok(esc) = serde_json::from_str::<EscalationFile>(&raw) else {
        return Ok(None);
    };
    let esc_rule = esc.failed_rule.trim();
    if !esc_rule.is_empty() && esc_rule == stop_state.last_failed_rule {
        return Ok(Some(esc_rule.to_owned()));
    }
    Ok(None)
}

fn has_receipt_tracked_change(
    changed: &BTreeSet<String>,
    extra_globs: &[String],
) -> Result<bool, StopGateError> {
    let matcher = build_globset(extra_globs)?;
    for rel in changed {
        let is_rs = Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"));
        let file_name = rel.rsplit('/').next().unwrap_or(rel);
        if is_rs
            || file_name.eq_ignore_ascii_case("Cargo.toml")
            || rel.eq_ignore_ascii_case("Cargo.lock")
            || matcher.is_match(rel)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_receipt(
    receipt_path: &Path,
    current_tree: &str,
) -> Result<Option<StopFailure>, StopGateError> {
    let raw = match std::fs::read_to_string(receipt_path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(Some(StopFailure {
                rule_id: "UNVERIFIED_STATE".to_owned(),
                target: ".archgate/verified_receipt.json".to_owned(),
                cause: "missing verified receipt for tracked code/manifest/template changes"
                    .to_owned(),
                detail: format!("current tree_sha256={current_tree}"),
                fix: "run `archgate verify` to generate a matching verified_receipt.json"
                    .to_owned(),
            }));
        }
        Err(source) => return Err(StopGateError::Io(source)),
    };

    let receipt: VerifiedReceipt = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(_) => {
            return Ok(Some(StopFailure {
                rule_id: "UNVERIFIED_STATE".to_owned(),
                target: ".archgate/verified_receipt.json".to_owned(),
                cause: "corrupt or unreadable verified_receipt.json".to_owned(),
                detail: format!("current tree_sha256={current_tree}"),
                fix: "re-run `archgate verify` to regenerate verified_receipt.json".to_owned(),
            }));
        }
    };

    if receipt.tree_sha256 != current_tree {
        return Ok(Some(StopFailure {
            rule_id: "UNVERIFIED_STATE".to_owned(),
            target: ".archgate/verified_receipt.json".to_owned(),
            cause: "workspace tree_sha256 does not match verified_receipt.json".to_owned(),
            detail: format!("receipt={}, current={current_tree}", receipt.tree_sha256),
            fix: "re-run `archgate verify` after final edits before stopping".to_owned(),
        }));
    }
    Ok(None)
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, StopGateError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|source| StopGateError::Glob {
            pattern: pat.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| StopGateError::Glob {
        pattern: patterns.join(", "),
        source,
    })
}
