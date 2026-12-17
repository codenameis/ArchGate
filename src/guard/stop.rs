use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::policy::{PolicyMode, StopState, VerifiedReceipt};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

pub const AUDIT_LOG_SCHEMA_VERSION: u32 = 1;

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
    #[error("audit_log.jsonl tampered at line {line}: {detail}")]
    AuditLogTampered { line: usize, detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    Edit,
    Cmd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub schema: u32,
    pub head_oid: String,
    pub kind: AuditEventKind,
    #[serde(default)]
    pub path: Option<String>,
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

pub(super) fn check_stop_escalation(
    paths: &WorkspacePaths,
) -> Result<Option<String>, StopGateError> {
    let current_head = paths.read_head_oid()?;
    let stop_state = read_stop_state_for_head(&paths.stop_state, &current_head)?;
    check_escalation_escape(&paths.escalation, &stop_state)
}

pub(super) fn evaluate_stop_gate(
    paths: &WorkspacePaths,
    input: &StopCheckInput,
) -> Result<StopDecision, StopGateError> {
    let current_head = paths.read_head_oid()?;
    let mut stop_state = read_stop_state_for_head(&paths.stop_state, &current_head)?;

    if let Some(esc_rule) = check_escalation_escape(&paths.escalation, &stop_state)? {
        return Ok(StopDecision::Escalated(esc_rule));
    }

    let mut changed = read_audit_paths_for_head(&paths.audit_log, &current_head)?;
    changed.extend(input.extra_dirty_files.iter().cloned());

    let mut failures = input.pending_failures.clone();
    let mut current_tree = String::new();
    if workspace::has_receipt_tracked_change(&changed, &input.receipt_extra_globs)? {
        current_tree = paths.compute_tree_sha256(&input.receipt_extra_globs)?;
        let expected_mode = expected_policy_mode(paths);
        if let Some(receipt_fail) = verify_receipt(
            &paths.verified_receipt,
            &current_head,
            &current_tree,
            expected_mode,
        )? {
            failures.push(receipt_fail);
        }
    }

    if failures.is_empty() {
        if paths.should_write_repo_logs() {
            let reset = StopState {
                consecutive_failures: 0,
                last_head_oid: current_head,
                last_tree_sha256: current_tree,
                last_failed_rule: String::new(),
                escalated: false,
            };
            workspace::write_json_atomic(&paths.stop_state, &reset)?;
        }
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
    if paths.should_write_repo_logs() {
        workspace::write_json_atomic(&paths.stop_state, &stop_state)?;
    }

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

pub(super) fn read_stop_state_for_head(
    path: &Path,
    current_head: &str,
) -> Result<StopState, StopGateError> {
    let state = match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<StopState>(&raw)?,
        Err(err) if err.kind() == ErrorKind::NotFound => StopState::default(),
        Err(source) => return Err(StopGateError::Io(source)),
    };
    if !state.last_head_oid.is_empty() && state.last_head_oid != current_head {
        return Ok(StopState {
            consecutive_failures: 0,
            last_head_oid: current_head.to_owned(),
            last_tree_sha256: String::new(),
            last_failed_rule: String::new(),
            escalated: false,
        });
    }
    Ok(state)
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

    let mut paths = BTreeSet::new();
    let mut seen_current_head_v1 = false;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)?;
        let is_v1 =
            val.get("schema").and_then(Value::as_u64) == Some(u64::from(AUDIT_LOG_SCHEMA_VERSION));
        if is_v1 {
            let rec: AuditLogRecord = serde_json::from_value(val)?;
            if rec.head_oid == head_oid {
                seen_current_head_v1 = true;
                match (rec.kind, rec.path) {
                    (AuditEventKind::Edit, Some(p)) if !p.trim().is_empty() => {
                        paths.insert(p);
                    }
                    (AuditEventKind::Edit, _) => {
                        return Err(StopGateError::AuditLogTampered {
                            line: idx + 1,
                            detail: "edit record missing non-empty path".to_owned(),
                        });
                    }
                    (AuditEventKind::Cmd, _) => {}
                }
            }
        } else if seen_current_head_v1 {
            return Err(StopGateError::AuditLogTampered {
                line: idx + 1,
                detail: "non-standard audit log record after current HEAD v1 record".to_owned(),
            });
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

fn expected_policy_mode(paths: &WorkspacePaths) -> PolicyMode {
    if paths.explicit_config.as_ref().is_some_and(|p| p.is_file())
        || paths.boundaries_toml.is_file()
    {
        PolicyMode::Explicit
    } else {
        PolicyMode::ZeroConfig
    }
}

fn verify_receipt(
    receipt_path: &Path,
    current_head: &str,
    current_tree: &str,
    expected_mode: PolicyMode,
) -> Result<Option<StopFailure>, StopGateError> {
    let raw = match std::fs::read_to_string(receipt_path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(Some(unverified_fail(
                "missing verified receipt for tracked code/manifest/template changes",
                &format!("current tree_sha256={current_tree}"),
                "run `archgate verify` to generate a matching verified_receipt.json",
            )));
        }
        Err(source) => return Err(StopGateError::Io(source)),
    };

    let Ok(receipt) = serde_json::from_str::<VerifiedReceipt>(&raw) else {
        return Ok(Some(unverified_fail(
            "corrupt or unreadable verified_receipt.json",
            &format!("current tree_sha256={current_tree}"),
            "re-run `archgate verify` to regenerate verified_receipt.json",
        )));
    };

    if receipt.head_oid != current_head {
        return Ok(Some(unverified_fail(
            "verified_receipt.json head_oid does not match current repository HEAD",
            &format!("receipt={}, current={current_head}", receipt.head_oid),
            "re-run `archgate verify` on the current HEAD",
        )));
    }
    if receipt.policy_mode != expected_mode {
        return Ok(Some(unverified_fail(
            "verified_receipt.json policy_mode does not match workspace policy",
            &format!(
                "receipt={:?}, expected={expected_mode:?}",
                receipt.policy_mode
            ),
            "re-run `archgate verify` under the active policy configuration",
        )));
    }
    if !receipt.passed_checks.iter().any(|c| c == "verify") {
        return Ok(Some(unverified_fail(
            "verified_receipt.json passed_checks is missing required `verify` pass",
            &format!("passed_checks={:?}", receipt.passed_checks),
            "run `archgate verify` before stopping",
        )));
    }
    if receipt.tree_sha256 != current_tree {
        return Ok(Some(unverified_fail(
            "workspace tree_sha256 does not match verified_receipt.json",
            &format!("receipt={}, current={current_tree}", receipt.tree_sha256),
            "re-run `archgate verify` after final edits before stopping",
        )));
    }
    Ok(None)
}

fn unverified_fail(cause: &str, detail: &str, fix: &str) -> StopFailure {
    StopFailure {
        rule_id: "UNVERIFIED_STATE".to_owned(),
        target: ".archgate/verified_receipt.json".to_owned(),
        cause: cause.to_owned(),
        detail: detail.to_owned(),
        fix: fix.to_owned(),
    }
}
