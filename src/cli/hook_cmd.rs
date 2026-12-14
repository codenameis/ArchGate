use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::boundary::{
    self, BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode, ScopeEnforce,
    SnapshotAction, ToolStrictness,
};
use crate::guard::{self, HookOutcome, StopCheckInput, StopFailure};
use crate::policy;
use crate::vcs::GitMode;
use crate::workspace::{AgentEnv, WorkspacePaths};

use super::args::{HookArgs, HookCommand};

pub(super) fn run_hook<R: Read>(
    root: &Path,
    config: Option<&PathBuf>,
    offline: bool,
    args: &HookArgs,
    stdin: R,
) -> HookOutcome {
    let code = args.block_exit_code();
    let opts = args.to_guard_options(AgentEnv::from_process_env());

    match args.event() {
        HookCommand::PreCmd => {
            let raw = match read_hook_input(args.input_path(), stdin, code) {
                Ok(text) => text,
                Err(outcome) => return outcome,
            };
            match extract_pre_cmd(&raw, code) {
                Ok(cmd) => guard::run_pre_cmd(&cmd, &opts),
                Err(outcome) => outcome,
            }
        }
        HookCommand::PreEdit => {
            let paths = match WorkspacePaths::new(root, None) {
                Ok(p) => p,
                Err(err) => return block_root_err(code, root, &err),
            };
            let raw = match read_hook_input(args.input_path(), stdin, code) {
                Ok(text) => text,
                Err(outcome) => return outcome,
            };
            let payload = unwrap_tool_input_json_if_wrapped(&raw);
            guard::run_pre_edit(&paths, &payload, &opts)
        }
        HookCommand::PostAudit => run_post_audit_hook(root, args, stdin, code),
        HookCommand::Stop => {
            let stop_boundary_mode = if opts.agent_env.is_full_scan() {
                BoundaryMode::Full
            } else {
                BoundaryMode::Diff
            };
            run_stop_hook(root, config, offline, code, stop_boundary_mode)
        }
    }
}

fn run_post_audit_hook<R: Read>(root: &Path, args: &HookArgs, stdin: R, code: u8) -> HookOutcome {
    let paths = match WorkspacePaths::new(root, None) {
        Ok(p) => p,
        Err(err) => return block_root_err(code, root, &err),
    };
    let raw = match read_hook_input(args.input_path(), stdin, code) {
        Ok(text) => text,
        Err(outcome) => return outcome,
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return HookOutcome::block(
            code,
            "HOOK_PAYLOAD_INVALID",
            "<payload>",
            "empty post-audit hook input",
            "expected JSON or workspace-relative file path",
            "pass file_path JSON or a valid file path",
        );
    }

    let raw_path = if trimmed.starts_with('{') {
        let unwrapped = unwrap_tool_input_json_if_wrapped(trimmed);
        match policy::extract_payload_path(&unwrapped) {
            Ok(p) => p,
            Err(err) => {
                return HookOutcome::block(
                    code,
                    "HOOK_PAYLOAD_INVALID",
                    "<payload>",
                    "invalid post-audit JSON payload",
                    &err.to_string(),
                    "provide valid JSON containing file_path or path",
                );
            }
        }
    } else {
        trimmed.to_owned()
    };

    match guard::record_post_audit(&paths, Path::new(&raw_path)) {
        Ok(()) => HookOutcome::allow(),
        Err(err) => HookOutcome::block(
            code,
            "HOOK_AUDIT_ERROR",
            &raw_path,
            "failed to record post-edit audit log entry",
            &err.to_string(),
            "ensure target path resides inside the workspace root",
        ),
    }
}

fn run_stop_hook(
    root: &Path,
    config: Option<&PathBuf>,
    offline: bool,
    code: u8,
    boundary_mode: BoundaryMode,
) -> HookOutcome {
    let paths = match WorkspacePaths::new(root, config.cloned()) {
        Ok(p) => p,
        Err(err) => return block_root_err(code, root, &err),
    };
    if let Some(cfg) = &paths.explicit_config
        && !cfg.is_file()
    {
        return HookOutcome::block(
            code,
            "CONFIG_INVALID",
            &cfg.display().to_string(),
            "explicit boundaries config file not found",
            "missing --config target",
            "pass an existing boundaries.toml or omit --config",
        );
    }

    match guard::check_stop_escalation(&paths) {
        Ok(Some(escalated)) => return escalated,
        Ok(None) => {}
        Err(err) => {
            return HookOutcome::block(
                code,
                "STOP_STATE_ERROR",
                ".archgate/stop_state.json",
                "failed to evaluate stop escalation state",
                &err.to_string(),
                "inspect .archgate/stop_state.json and .agents/.state/ESCALATION.json",
            );
        }
    }

    let (pending_failures, dirty_files, receipt_extra_globs) =
        collect_stop_boundary_findings(&paths, offline, boundary_mode);

    match guard::evaluate_stop_gate(
        &paths,
        &StopCheckInput {
            receipt_extra_globs,
            extra_dirty_files: dirty_files,
            pending_failures,
            block_exit_code: code,
        },
    ) {
        Ok(outcome) => outcome,
        Err(err) => HookOutcome::block(
            code,
            "STOP_GATE_ERROR",
            ".archgate/stop_state.json",
            "stop gate evaluation failed",
            &err.to_string(),
            "inspect workspace permissions and runtime artifacts under .archgate/",
        ),
    }
}

fn collect_stop_boundary_findings(
    paths: &WorkspacePaths,
    offline: bool,
    mode: BoundaryMode,
) -> (Vec<StopFailure>, BTreeSet<String>, Vec<String>) {
    let boundary_opts = BoundaryOptions {
        mode,
        max_issues: 12,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: if offline {
            NetworkMode::Offline
        } else {
            NetworkMode::Online
        },
        git_mode: GitMode::Auto,
        agent_env: AgentEnv::new(true),
    };

    match boundary::run_boundary(paths, &boundary_opts) {
        Ok(res) => {
            let failures = res
                .violations
                .into_iter()
                .map(|d| StopFailure {
                    rule_id: d.rule_id,
                    target: d.file,
                    cause: d.message,
                    detail: format!("line {}", d.line),
                    fix: "resolve boundary violations reported by `archgate boundary`".to_owned(),
                })
                .collect();
            (failures, res.dirty_files, res.receipt_extra_globs)
        }
        Err(err) => (
            vec![StopFailure {
                rule_id: "BOUNDARY_ERROR".to_owned(),
                target: "workspace".to_owned(),
                cause: "boundary gate failed to run".to_owned(),
                detail: err.to_string(),
                fix: "fix Cargo.toml or workspace errors and re-run `archgate boundary`".to_owned(),
            }],
            BTreeSet::new(),
            vec!["templates/**".to_owned()],
        ),
    }
}

fn read_hook_input<R: Read>(
    input_path: Option<&PathBuf>,
    mut stdin: R,
    code: u8,
) -> Result<String, HookOutcome> {
    if let Some(path) = input_path {
        return std::fs::read_to_string(path).map_err(|err| {
            HookOutcome::block(
                code,
                "HOOK_PAYLOAD_INVALID",
                &path.display().to_string(),
                "failed to read --input hook payload file",
                &err.to_string(),
                "verify the --input file path exists and contains UTF-8",
            )
        });
    }
    let mut buf = String::new();
    stdin.read_to_string(&mut buf).map_err(|err| {
        HookOutcome::block(
            code,
            "HOOK_PAYLOAD_INVALID",
            "<stdin>",
            "failed to read hook payload from stdin",
            &err.to_string(),
            "pass UTF-8 hook payload on stdin or via --input <FILE>",
        )
    })?;
    Ok(buf)
}

fn extract_pre_cmd(raw: &str, code: u8) -> Result<String, HookOutcome> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HookOutcome::block(
            code,
            "HOOK_PAYLOAD_INVALID",
            "<payload>",
            "empty pre-cmd hook input",
            "expected command string or JSON object",
            "provide command string or JSON with `command` field",
        ));
    }
    if !trimmed.starts_with('{') {
        return Ok(trimmed.to_owned());
    }

    let val: Value = serde_json::from_str(trimmed).map_err(|err| {
        HookOutcome::block(
            code,
            "HOOK_PAYLOAD_INVALID",
            "<payload>",
            "malformed pre-cmd JSON payload",
            &err.to_string(),
            "provide valid JSON with a string `command` field",
        )
    })?;
    let target_obj = val
        .as_object()
        .and_then(|root_obj| {
            root_obj
                .get("tool_input")
                .and_then(Value::as_object)
                .or(Some(root_obj))
        })
        .ok_or_else(|| {
            HookOutcome::block(
                code,
                "HOOK_PAYLOAD_INVALID",
                "<payload>",
                "pre-cmd JSON root must be an object",
                "unexpected JSON root type",
                "provide a JSON object with `command`",
            )
        })?;

    for key in ["command", "cmd", "CommandLine"] {
        if let Some(cmd) = target_obj.get(key).and_then(Value::as_str)
            && !cmd.trim().is_empty()
        {
            return Ok(cmd.to_owned());
        }
    }

    Err(HookOutcome::block(
        code,
        "HOOK_PAYLOAD_INVALID",
        "<payload>",
        "pre-cmd JSON payload is missing string `command` field",
        "expected command, cmd, or CommandLine string",
        "provide `{\"command\": \"...\"}`",
    ))
}

fn unwrap_tool_input_json_if_wrapped(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
        && !map.contains_key("file_path")
        && !map.contains_key("path")
        && let Some(inner @ Value::Object(_)) = map.get("tool_input")
    {
        return inner.to_string();
    }
    raw.to_owned()
}

fn block_root_err(code: u8, root: &Path, err: &dyn std::fmt::Display) -> HookOutcome {
    HookOutcome::block(
        code,
        "HOOK_ROOT_INVALID",
        &root.display().to_string(),
        "failed to resolve workspace root",
        &err.to_string(),
        "pass an existing Rust workspace directory via --root <DIR>",
    )
}
