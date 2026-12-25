use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::audit::contract::{build_workspace_map, render_map_text};
use crate::boundary;
use crate::guard::{self, HookOutcome};
use crate::policy::NetworkMode;
use crate::vcs::GitMode;
use crate::workspace::WorkspacePaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HookWireFormat {
    Raw,
    Antigravity,
}

pub(super) fn is_harness_initialized(root: &Path, has_explicit_config: bool) -> bool {
    has_explicit_config
        || root.join("rattle-gate.toml").is_file()
        || root.join("boundaries.toml").is_file()
        || root.join(".agents").join("hooks.json").is_file()
}

pub(super) fn run_session_start(
    root: &Path,
    config: Option<&PathBuf>,
    network: NetworkMode,
    wire: HookWireFormat,
) -> HookOutcome {
    let empty_allow = || HookOutcome {
        exit_code: 0,
        stdout: match wire {
            HookWireFormat::Antigravity => "{}\n".to_owned(),
            HookWireFormat::Raw => String::new(),
        },
        stderr: String::new(),
    };
    if !is_harness_initialized(root, config.is_some()) {
        return empty_allow();
    }
    let Ok(paths) = WorkspacePaths::new(root, config.cloned()) else {
        return empty_allow();
    };
    let Ok(map) = build_workspace_map(&paths, GitMode::Off, network) else {
        return empty_allow();
    };
    let text = render_map_text(&map);
    match wire {
        HookWireFormat::Antigravity => {
            let payload = serde_json::json!({
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": format!("[archgate map]\n{text}")
                        }
                    }
                ]
            });
            HookOutcome {
                exit_code: 0,
                stdout: format!("{payload}\n"),
                stderr: String::new(),
            }
        }
        HookWireFormat::Raw => HookOutcome {
            exit_code: 0,
            stdout: text,
            stderr: String::new(),
        },
    }
}

pub(super) fn run_pre_edit_arch_check(
    paths: &WorkspacePaths,
    payload_json: &str,
    code: u8,
) -> HookOutcome {
    let Ok(raw_path) = guard::extract_payload_path(payload_json) else {
        return HookOutcome::allow();
    };
    let Ok(rel_key) = paths.resolve_jailed_path(Path::new(&raw_path)) else {
        return HookOutcome::allow();
    };
    let before_opt = std::fs::read_to_string(paths.root.join(&rel_key)).ok();
    let Ok(reconstructed) = guard::reconstruct_pre_edit(payload_json, before_opt.as_deref()) else {
        return HookOutcome::allow();
    };
    match boundary::check_single_file_edit(paths, &rel_key, &reconstructed.after_content) {
        Ok(Some(hit)) => HookOutcome::block(
            code,
            hit.rule_id,
            &format!("{rel_key}:{}", hit.line),
            &hit.cause,
            &hit.detail,
            &hit.fix,
        ),
        Ok(None) => HookOutcome::allow(),
        Err(err) => HookOutcome::block(
            code,
            "CONFIG_INVALID",
            &rel_key,
            "failed to evaluate boundary policy in pre-edit hook",
            &err.to_string(),
            "fix boundaries.toml syntax or policy error",
        ),
    }
}

pub(super) fn read_hook_input<R: Read>(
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

pub(super) fn extract_pre_cmd(raw: &str, code: u8) -> Result<String, HookOutcome> {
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

pub(super) fn unwrap_tool_input_json_if_wrapped(raw: &str) -> String {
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

pub(super) fn block_root_err(code: u8, root: &Path, err: &dyn std::fmt::Display) -> HookOutcome {
    HookOutcome::block(
        code,
        "HOOK_ROOT_INVALID",
        &root.display().to_string(),
        "failed to resolve workspace root",
        &err.to_string(),
        "pass an existing Rust workspace directory via --root <DIR>",
    )
}
