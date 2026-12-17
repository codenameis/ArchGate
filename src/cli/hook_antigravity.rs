use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use crate::guard::HookOutcome;
use crate::workspace::strip_windows_verbatim_prefix;

use super::args::HookCommand;

#[derive(Debug, Clone)]
pub(super) struct AntigravityEnvelope {
    cwd: Option<PathBuf>,
    workspace_paths: Vec<PathBuf>,
    artifact_dir: Option<PathBuf>,
    error: Option<String>,
    tool_name: Option<String>,
    tool_args: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NormalizedEdit {
    raw_path: String,
    pub(super) payload_json: Option<String>,
}

pub(super) fn parse_envelope(raw: &str) -> Option<AntigravityEnvelope> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let Value::Object(obj) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };
    let is_agy = obj.contains_key("hookEventName")
        || obj.contains_key("toolCall")
        || obj.contains_key("terminationReason")
        || obj.contains_key("workspacePaths");
    if !is_agy {
        return None;
    }
    let tool_call = obj.get("toolCall").and_then(Value::as_object);
    let tool_name = tool_call
        .and_then(|tc| tc.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let tool_args = tool_call
        .and_then(|tc| tc.get("args"))
        .and_then(Value::as_object)
        .cloned();
    let workspace_paths = obj
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect()
        });
    Some(AntigravityEnvelope {
        cwd: obj.get("cwd").and_then(Value::as_str).map(PathBuf::from),
        workspace_paths,
        artifact_dir: obj
            .get("artifactDirectoryPath")
            .and_then(Value::as_str)
            .map(PathBuf::from),
        error: obj.get("error").and_then(Value::as_str).map(str::to_owned),
        tool_name,
        tool_args,
    })
}

pub(super) fn resolve_effective_root(cli_root: &Path, env: &AntigravityEnvelope) -> PathBuf {
    if cli_root != Path::new(".") {
        return cli_root.to_path_buf();
    }
    if let Some(arg_cwd) = env
        .tool_args
        .as_ref()
        .and_then(|args| args.get("cwd"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
        && arg_cwd.is_dir()
    {
        return arg_cwd;
    }
    if let Some(cwd) = &env.cwd
        && cwd.is_dir()
    {
        return cwd.clone();
    }
    if let Some(ws) = env.workspace_paths.iter().find(|p| p.is_dir()) {
        return ws.clone();
    }
    cli_root.to_path_buf()
}

pub(super) fn extract_commands(env: &AntigravityEnvelope) -> Result<Vec<String>, String> {
    let Some(args) = &env.tool_args else {
        return Err("Antigravity PreToolUse payload is missing `toolCall.args`".to_owned());
    };
    if let Some(items) = args.get("commands").and_then(Value::as_array) {
        if items.is_empty() {
            return Err("Antigravity `commands` array must not be empty".to_owned());
        }
        let mut cmds = Vec::with_capacity(items.len());
        for item in items {
            let Some(cmd) = item
                .as_object()
                .and_then(|obj| find_non_empty_str(obj, &["command", "cmd", "CommandLine"]))
            else {
                return Err("each entry in `commands` must provide a string `command`".to_owned());
            };
            cmds.push(cmd.to_owned());
        }
        return Ok(cmds);
    }
    let Some(cmd) = find_non_empty_str(args, &["CommandLine", "command", "cmd"]) else {
        return Err("Antigravity PreToolUse `args` is missing string `CommandLine`".to_owned());
    };
    Ok(vec![cmd.to_owned()])
}

pub(super) fn normalize_edits(
    env: &AntigravityEnvelope,
    root: &Path,
) -> Result<Vec<NormalizedEdit>, String> {
    let Some(args) = &env.tool_args else {
        return Err("Antigravity edit PreToolUse payload is missing `toolCall.args`".to_owned());
    };
    let arg_cwd = args
        .get("cwd")
        .and_then(Value::as_str)
        .map(Path::new)
        .filter(|p| p.is_dir());

    if let Some(items) = args.get("edits").and_then(Value::as_array)
        && (env.tool_name.as_deref() == Some("mcp_agy-fast_fast_apply_edits")
            || items
                .first()
                .and_then(Value::as_object)
                .is_some_and(|obj| obj.contains_key("path") || obj.contains_key("file_path")))
    {
        if items.is_empty() {
            return Err("Antigravity `edits` array must not be empty".to_owned());
        }
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(obj) = item.as_object() else {
                return Err("each entry in `edits` must be a JSON object".to_owned());
            };
            out.push(normalize_single_edit(obj, env, root, arg_cwd)?);
        }
        return Ok(out);
    }

    Ok(vec![normalize_single_edit(args, env, root, arg_cwd)?])
}

pub(super) fn extract_post_paths(
    env: &AntigravityEnvelope,
    root: &Path,
) -> Result<Vec<String>, String> {
    if env
        .error
        .as_deref()
        .is_some_and(|err| !err.trim().is_empty())
    {
        return Ok(Vec::new());
    }
    if matches!(
        env.tool_name.as_deref(),
        Some("run_command" | "mcp_agy-fast_fast_run_checks")
    ) {
        return Ok(Vec::new());
    }
    let Some(args) = &env.tool_args else {
        return Ok(Vec::new());
    };
    let arg_cwd = args
        .get("cwd")
        .and_then(Value::as_str)
        .map(Path::new)
        .filter(|p| p.is_dir());

    if let Some(items) = args.get("edits").and_then(Value::as_array)
        && (env.tool_name.as_deref() == Some("mcp_agy-fast_fast_apply_edits")
            || items
                .first()
                .and_then(Value::as_object)
                .is_some_and(|obj| obj.contains_key("path") || obj.contains_key("file_path")))
    {
        let mut out = Vec::new();
        for item in items {
            let Some(obj) = item.as_object() else {
                return Err("each entry in post-audit `edits` must be an object".to_owned());
            };
            let raw = extract_target_path(obj)?;
            let resolved = resolve_against_cwd(&raw, arg_cwd);
            if !is_in_artifact_dir(&resolved, env, root) {
                out.push(resolved);
            }
        }
        return Ok(out);
    }

    let raw = extract_target_path(args)?;
    let resolved = resolve_against_cwd(&raw, arg_cwd);
    if is_in_artifact_dir(&resolved, env, root) {
        Ok(Vec::new())
    } else {
        Ok(vec![resolved])
    }
}

pub(super) fn format_outcome(event: HookCommand, outcome: &HookOutcome) -> HookOutcome {
    let stdout = match event {
        HookCommand::PreEdit | HookCommand::PreCmd => {
            if outcome.exit_code == 0 {
                "{\"decision\":\"allow\"}\n".to_owned()
            } else {
                serde_json::json!({
                    "decision": "deny",
                    "reason": outcome.stderr.trim(),
                })
                .to_string()
                    + "\n"
            }
        }
        HookCommand::PostAudit => "{}\n".to_owned(),
        HookCommand::SessionStart => outcome.stdout.clone(),
        HookCommand::Stop => {
            if outcome.exit_code == 0 {
                "{}\n".to_owned()
            } else {
                serde_json::json!({
                    "decision": "continue",
                    "reason": outcome.stderr.trim(),
                })
                .to_string()
                    + "\n"
            }
        }
    };
    HookOutcome {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn normalize_single_edit(
    obj: &Map<String, Value>,
    env: &AntigravityEnvelope,
    root: &Path,
    arg_cwd: Option<&Path>,
) -> Result<NormalizedEdit, String> {
    let raw_path = resolve_against_cwd(&extract_target_path(obj)?, arg_cwd);
    if is_in_artifact_dir(&raw_path, env, root) {
        return Ok(NormalizedEdit {
            raw_path,
            payload_json: None,
        });
    }

    let mut canonical = Map::new();
    canonical.insert("file_path".to_owned(), Value::String(raw_path.clone()));

    if let Some(text) = find_any_str(obj, &["Content", "CodeContent", "create", "content"]) {
        canonical.insert("content".to_owned(), Value::String(text.to_owned()));
        if obj.get("Append").and_then(Value::as_bool) == Some(true)
            || obj.get("append").and_then(Value::as_bool) == Some(true)
        {
            canonical.insert("append".to_owned(), Value::Bool(true));
        }
    } else if let Some(edits_arr) = obj
        .get("Edits")
        .or_else(|| obj.get("ReplacementChunks"))
        .or_else(|| obj.get("hunks"))
        .or_else(|| obj.get("edits"))
        .and_then(Value::as_array)
    {
        canonical.insert("edits".to_owned(), Value::Array(convert_hunks(edits_arr)?));
    } else if let (Some(old_str), Some(new_str)) = (
        find_any_str(obj, &["Target", "TargetContent", "target", "old_string"]),
        find_any_str(
            obj,
            &[
                "Replacement",
                "ReplacementContent",
                "replacement",
                "new_string",
            ],
        ),
    ) {
        canonical.insert("old_string".to_owned(), Value::String(old_str.to_owned()));
        canonical.insert("new_string".to_owned(), Value::String(new_str.to_owned()));
        let replace_all = obj
            .get("AllowMultiple")
            .or_else(|| obj.get("replaceAll"))
            .or_else(|| obj.get("replace_all"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        canonical.insert("replace_all".to_owned(), Value::Bool(replace_all));
    } else {
        return Err(format!(
            "Antigravity edit payload for `{raw_path}` is missing content or replacement fields"
        ));
    }

    Ok(NormalizedEdit {
        raw_path,
        payload_json: Some(Value::Object(canonical).to_string()),
    })
}

fn convert_hunks(items: &[Value]) -> Result<Vec<Value>, String> {
    if items.is_empty() {
        return Err("edit hunks array must not be empty".to_owned());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(hunk) = item.as_object() else {
            return Err("each edit hunk must be a JSON object".to_owned());
        };
        let Some(old_str) =
            find_any_str(hunk, &["Target", "TargetContent", "target", "old_string"])
        else {
            return Err("edit hunk is missing Target/old_string".to_owned());
        };
        let Some(new_str) = find_any_str(
            hunk,
            &[
                "Replacement",
                "ReplacementContent",
                "replacement",
                "new_string",
            ],
        ) else {
            return Err("edit hunk is missing Replacement/new_string".to_owned());
        };
        let replace_all = hunk
            .get("AllowMultiple")
            .or_else(|| hunk.get("replaceAll"))
            .or_else(|| hunk.get("replace_all"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        out.push(serde_json::json!({
            "old_string": old_str,
            "new_string": new_str,
            "replace_all": replace_all,
        }));
    }
    Ok(out)
}

fn extract_target_path(obj: &Map<String, Value>) -> Result<String, String> {
    find_non_empty_str(obj, &["TargetFile", "Path", "file_path", "path"])
        .map(str::to_owned)
        .ok_or_else(|| "missing TargetFile, Path, file_path, or path field".to_owned())
}

fn find_any_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}

fn find_non_empty_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

fn resolve_against_cwd(raw_path: &str, arg_cwd: Option<&Path>) -> String {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        return raw_path.to_owned();
    }
    if let Some(cwd) = arg_cwd {
        return cwd.join(p).to_string_lossy().into_owned();
    }
    raw_path.to_owned()
}

fn is_in_artifact_dir(raw_path: &str, env: &AntigravityEnvelope, root: &Path) -> bool {
    let Some(artifact_dir) = &env.artifact_dir else {
        return false;
    };
    let art_candidate = if artifact_dir.is_absolute() {
        artifact_dir.clone()
    } else {
        root.join(artifact_dir)
    };
    let art = resolve_lexical_or_canon(&art_candidate);
    let candidate = {
        let p = Path::new(raw_path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    };
    let resolved = resolve_lexical_or_canon(&candidate);
    resolved.starts_with(&art)
}

fn resolve_lexical_or_canon(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return strip_windows_verbatim_prefix(canon);
    }
    let mut existing = path.to_path_buf();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        suffix.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.exists() {
        std::fs::canonicalize(&existing)
            .map(strip_windows_verbatim_prefix)
            .unwrap_or(existing)
    } else {
        existing
    };
    for part in suffix.into_iter().rev() {
        match Path::new(&part).components().next() {
            Some(Component::ParentDir) => {
                let _popped = base.pop();
            }
            Some(Component::CurDir) => {}
            _ => base.push(part),
        }
    }
    base
}

#[cfg(test)]
mod tests {
    #[test]
    fn antigravity_envelope_normalizes_tools_and_artifacts() {
        use super::{normalize_edits, parse_envelope};

        let edit_raw = serde_json::json!({
            "hookEventName": "PreToolUse",
            "cwd": ".",
            "artifactDirectoryPath": "tmp_artifacts",
            "toolCall": {
                "name": "edit_file",
                "args": { "Path": "src/lib.rs", "Target": "a", "Replacement": "b" }
            }
        })
        .to_string();
        let env = parse_envelope(&edit_raw).unwrap();
        let edits = normalize_edits(&env, std::path::Path::new(".")).unwrap();
        assert_eq!(edits.len(), 1);
        let payload: serde_json::Value =
            serde_json::from_str(edits[0].payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(payload["file_path"], "src/lib.rs");
        assert_eq!(payload["old_string"], "a");
        assert_eq!(payload["new_string"], "b");

        let art_raw = serde_json::json!({
            "hookEventName": "PreToolUse",
            "artifactDirectoryPath": "tmp_artifacts_missing",
            "toolCall": {
                "name": "write_file",
                "args": { "Path": "tmp_artifacts_missing/plan.md", "Content": "hi", "Append": true }
            }
        })
        .to_string();
        let art_env = parse_envelope(&art_raw).unwrap();
        let art_edits = normalize_edits(&art_env, std::path::Path::new(".")).unwrap();
        assert!(art_edits[0].payload_json.is_none());
    }

    #[test]
    fn antigravity_envelope_formats_decisions_and_post_paths() {
        use super::{extract_commands, extract_post_paths, format_outcome, parse_envelope};
        use crate::cli::args::HookCommand;
        use crate::guard::HookOutcome;

        let cmd_raw = serde_json::json!({
            "hookEventName": "PreToolUse",
            "toolCall": { "name": "mcp_agy-fast_fast_run_checks", "args": { "commands": [{ "command": "git status" }] } }
        })
        .to_string();
        let cmds = extract_commands(&parse_envelope(&cmd_raw).unwrap()).unwrap();
        assert_eq!(cmds, vec!["git status"]);

        let failed_post = serde_json::json!({
            "hookEventName": "PostToolUse",
            "error": "not found",
            "toolCall": { "name": "edit_file", "args": { "Path": "src/lib.rs" } }
        })
        .to_string();
        assert_eq!(
            extract_post_paths(
                &parse_envelope(&failed_post).unwrap(),
                std::path::Path::new(".")
            )
            .unwrap(),
            Vec::<String>::new()
        );

        let deny_out = format_outcome(
            HookCommand::PreEdit,
            &HookOutcome::block(
                2,
                "SCOPE-003",
                "clippy.toml",
                "locked",
                "clippy.toml",
                "revert",
            ),
        );
        assert_eq!(deny_out.exit_code, 0);
        let deny_json: serde_json::Value = serde_json::from_str(deny_out.stdout.trim()).unwrap();
        assert_eq!(deny_json["decision"], "deny");

        let stop_out = format_outcome(
            HookCommand::Stop,
            &HookOutcome::block(
                2,
                "UNVERIFIED_STATE",
                "src/lib.rs",
                "stale",
                "retry 1/3",
                "verify",
            ),
        );
        assert_eq!(stop_out.exit_code, 0);
        let stop_json: serde_json::Value = serde_json::from_str(stop_out.stdout.trim()).unwrap();
        assert_eq!(stop_json["decision"], "continue");
    }
}
