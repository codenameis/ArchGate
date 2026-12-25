mod pre_edit;
mod pre_edit_rules;
mod shell;
mod shell_lex;
mod shell_rules;
mod stop;

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::Path;

use thiserror::Error;

use crate::workspace::{AgentEnv, LockPolicyFlags, WorkspaceError, WorkspacePaths};

pub use crate::policy::ScopeContract;
pub use pre_edit::{PreEditError, ReconstructedEdit, extract_payload_path, reconstruct_pre_edit};
pub use stop::{
    AUDIT_LOG_SCHEMA_VERSION, AuditEventKind, AuditLogRecord, StopCheckInput, StopDecision,
    StopFailure, StopGateError,
};

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("guard I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Stop(#[from] StopGateError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutcome {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl HookOutcome {
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    #[must_use]
    pub fn block(
        exit_code: u8,
        rule: &str,
        target: &str,
        cause: &str,
        detail: &str,
        fix: &str,
    ) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: format!("[BLOCK:{rule}] {target}: {cause}\n  detail: {detail}\n  fix: {fix}\n"),
        }
    }

    #[must_use]
    pub fn escalated(rule: &str) -> Self {
        Self {
            exit_code: 0,
            stdout: String::new(),
            stderr: format!("[ESCALATED:{rule}]\n"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardOptions {
    pub block_exit_code: u8,
    pub lock_tests: bool,
    pub lock_config: bool,
    pub agent_env: AgentEnv,
}

impl Default for GuardOptions {
    fn default() -> Self {
        Self {
            block_exit_code: 2,
            lock_tests: true,
            lock_config: true,
            agent_env: AgentEnv::from_process_env(),
        }
    }
}

#[must_use]
pub fn run_pre_cmd(cmd: &str, opts: &GuardOptions) -> HookOutcome {
    match shell::scan_command(cmd, 0) {
        Ok(()) => HookOutcome::allow(),
        Err(v) => HookOutcome::block(
            opts.block_exit_code,
            v.rule,
            &v.target,
            &v.cause,
            &v.detail,
            &v.fix,
        ),
    }
}

#[must_use]
pub fn run_pre_edit(
    paths: &WorkspacePaths,
    payload_json: &str,
    opts: &GuardOptions,
) -> HookOutcome {
    let (rel_key, before_opt, after_content) =
        match resolve_and_reconstruct(paths, payload_json, opts.block_exit_code) {
            Ok(parts) => parts,
            Err(outcome) => return outcome,
        };

    let current_head = match paths.read_head_oid() {
        Ok(oid) => oid,
        Err(err) => {
            return HookOutcome::block(
                opts.block_exit_code,
                "SCOPE-003",
                &rel_key,
                "failed to resolve workspace HEAD OID",
                &err.to_string(),
                "verify repository metadata integrity",
            );
        }
    };

    if let Some(res) = pre_edit_rules::check_conditional_agent_files(
        paths,
        &rel_key,
        before_opt.as_deref(),
        &after_content,
        &current_head,
    ) {
        return match res {
            Ok(()) => HookOutcome::allow(),
            Err(b) => HookOutcome::block(
                opts.block_exit_code,
                b.rule,
                &b.target,
                &b.cause,
                &b.detail,
                &b.fix,
            ),
        };
    }

    let locks = opts.agent_env.effective_locks(LockPolicyFlags {
        lock_tests: opts.lock_tests,
        lock_config: opts.lock_config,
    });
    match pre_edit_rules::validate_edit_policies(
        paths,
        &pre_edit_rules::EditPolicyInput {
            rel_key: &rel_key,
            before_opt: before_opt.as_deref(),
            after: &after_content,
            current_head: &current_head,
            locks,
        },
    ) {
        Ok(()) => HookOutcome::allow(),
        Err(b) => HookOutcome::block(
            opts.block_exit_code,
            b.rule,
            &b.target,
            &b.cause,
            &b.detail,
            &b.fix,
        ),
    }
}

fn resolve_and_reconstruct(
    paths: &WorkspacePaths,
    payload_json: &str,
    exit_code: u8,
) -> Result<(String, Option<String>, String), HookOutcome> {
    let raw_path = pre_edit::extract_payload_path(payload_json).map_err(|err| {
        HookOutcome::block(
            exit_code,
            "HOOK_PAYLOAD_INVALID",
            "<payload>",
            "invalid pre-edit hook JSON payload",
            &err.to_string(),
            "provide valid JSON with file_path/path and one edit format",
        )
    })?;

    let rel_key = paths
        .resolve_jailed_path(Path::new(&raw_path))
        .map_err(|err| {
            HookOutcome::block(
                exit_code,
                "SCOPE-003",
                &raw_path,
                "target path violates workspace path jail",
                &err.to_string(),
                "edit only concrete files inside the workspace root",
            )
        })?;

    let before_opt = read_optional_text(&paths.root.join(&rel_key)).map_err(|err| {
        HookOutcome::block(
            exit_code,
            "SCOPE-003",
            &rel_key,
            "failed to read target file prior to edit",
            &err.to_string(),
            "ensure target path is readable UTF-8",
        )
    })?;

    let reconstructed = pre_edit::reconstruct_pre_edit(payload_json, before_opt.as_deref())
        .map_err(|err| {
            HookOutcome::block(
                exit_code,
                "HOOK_PAYLOAD_INVALID",
                &rel_key,
                "failed to reconstruct in-memory edit content",
                &err.to_string(),
                "ensure old_string matches uniquely and edit payload is well-formed",
            )
        })?;

    Ok((rel_key, before_opt, reconstructed.after_content))
}

#[must_use]
pub fn run_pre_edit_batch(
    paths: &WorkspacePaths,
    payload_jsons: &[String],
    opts: &GuardOptions,
) -> HookOutcome {
    let mut batch_rel_keys = std::collections::BTreeSet::new();
    for payload_json in payload_jsons {
        let outcome = run_pre_edit(paths, payload_json, opts);
        if outcome.exit_code != 0 {
            return outcome;
        }
        if let Ok(raw_path) = pre_edit::extract_payload_path(payload_json)
            && let Ok(rel_key) = paths.resolve_jailed_path(Path::new(&raw_path))
        {
            batch_rel_keys.insert(rel_key);
        }
    }
    if !paths.scope_contract.is_file() && batch_rel_keys.len() > 1 {
        let Ok(current_head) = paths.read_head_oid() else {
            return HookOutcome::allow();
        };
        let mut touched =
            stop::read_audit_paths_for_head(&paths.audit_log, &current_head).unwrap_or_default();
        touched.extend(batch_rel_keys);
        if touched.len() > 5 {
            return HookOutcome::block(
                opts.block_exit_code,
                "SCOPE-001",
                ".agents/.state/scope_contract.json",
                "batched uncontracted edit exceeds 5-file anti-shotgun limit",
                &format!("unique_files={} > 5", touched.len()),
                "write .agents/.state/scope_contract.json or consolidate edits <= 5 files",
            );
        }
    }
    HookOutcome::allow()
}

pub fn record_post_audit(paths: &WorkspacePaths, raw_path: &Path) -> Result<(), GuardError> {
    if !paths.should_write_repo_logs() {
        return Ok(());
    }
    let rel_key = paths.resolve_jailed_path(raw_path)?;
    let head_oid = paths.read_head_oid()?;
    if let Some(parent) = paths.audit_log.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let rec = AuditLogRecord {
        schema: AUDIT_LOG_SCHEMA_VERSION,
        head_oid,
        kind: AuditEventKind::Edit,
        path: Some(rel_key),
    };
    let mut line = serde_json::to_vec(&rec)?;
    line.push(b'\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.audit_log)?;
    file.write_all(&line)?;
    Ok(())
}

pub fn check_stop_escalation(paths: &WorkspacePaths) -> Result<Option<HookOutcome>, GuardError> {
    Ok(stop::check_stop_escalation(paths)?.map(|rule| HookOutcome::escalated(&rule)))
}

pub fn evaluate_stop_gate(
    paths: &WorkspacePaths,
    input: &StopCheckInput,
) -> Result<HookOutcome, GuardError> {
    let outcome = match stop::evaluate_stop_gate(paths, input)? {
        StopDecision::Allow => HookOutcome::allow(),
        StopDecision::Escalated(rule) => HookOutcome::escalated(&rule),
        StopDecision::Block {
            exit_code,
            rule,
            target,
            cause,
            detail,
            fix,
        } => HookOutcome::block(exit_code, &rule, &target, &cause, &detail, &fix),
    };
    Ok(outcome)
}

fn read_optional_text(path: &Path) -> Result<Option<String>, std::io::Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::HookOutcome;

    #[test]
    fn hook_outcome_formats_exact_one_shot_and_escalation_lines() {
        let allow = HookOutcome::allow();
        assert_eq!(allow.exit_code, 0);
        assert_eq!(allow.stdout, "");
        assert_eq!(allow.stderr, "");

        let blocked = HookOutcome::block(
            2,
            "SCOPE-003",
            "clippy.toml",
            "protected file",
            "clippy.toml",
            "revert edit",
        );
        assert_eq!(blocked.exit_code, 2);
        assert_eq!(
            blocked.stderr,
            "[BLOCK:SCOPE-003] clippy.toml: protected file\n  detail: clippy.toml\n  fix: revert edit\n"
        );

        let esc = HookOutcome::escalated("ARCH-001");
        assert_eq!(esc.exit_code, 0);
        assert_eq!(esc.stderr, "[ESCALATED:ARCH-001]\n");
    }
}
