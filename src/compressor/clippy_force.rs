use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

use crate::policy::{ClippyForceCfg, RattleDiagnostic, RattleExitCode};

const SCRUBBED_ENV_VARS: [&str; 6] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CLIPPY_CONF_DIR",
];

const MANDATORY_FORBID_LINTS: [(&str, &str); 21] = [
    ("clippy::unwrap_used", "RG-CLIPPY-001"),
    ("clippy::expect_used", "RG-CLIPPY-001"),
    ("clippy::panic", "RG-CLIPPY-002"),
    ("clippy::todo", "RG-CLIPPY-002"),
    ("clippy::unimplemented", "RG-CLIPPY-002"),
    ("clippy::unreachable", "RG-CLIPPY-002"),
    ("clippy::exit", "RG-CLIPPY-002"),
    ("clippy::indexing_slicing", "RG-CLIPPY-003"),
    ("clippy::string_slice", "RG-CLIPPY-003"),
    ("clippy::ptr_arg", "RG-CLIPPY-004"),
    ("clippy::needless_range_loop", "RG-CLIPPY-005"),
    ("clippy::fn_params_excessive_bools", "RG-CLIPPY-006"),
    ("clippy::struct_excessive_bools", "RG-CLIPPY-006"),
    ("clippy::cognitive_complexity", "RG-CLIPPY-007"),
    ("clippy::too_many_lines", "RG-CLIPPY-007"),
    ("clippy::too_many_arguments", "RG-CLIPPY-007"),
    ("clippy::type_complexity", "RG-CLIPPY-007"),
    ("unused_must_use", "RG-CLIPPY-008"),
    ("let_underscore_drop", "RG-CLIPPY-008"),
    ("clippy::let_underscore_must_use", "RG-CLIPPY-008"),
    ("clippy::map_err_ignore", "RG-CLIPPY-008"),
];

const EXTRA_FORBID_LINTS: [(&str, &str); 2] = [
    ("clippy::dbg_macro", "RG-CLIPPY-008"),
    ("unsafe_op_in_unsafe_fn", "RG-CLIPPY-008"),
];

#[must_use]
pub fn build_encoded_forbid_flags(cfg: &ClippyForceCfg) -> String {
    build_encoded_flags("-F", cfg)
}

#[must_use]
pub fn build_encoded_deny_flags(cfg: &ClippyForceCfg) -> String {
    build_encoded_flags("-D", cfg)
}

fn build_encoded_flags(level_flag: &str, cfg: &ClippyForceCfg) -> String {
    let mut parts = Vec::with_capacity(MANDATORY_FORBID_LINTS.len() * 2 + 8);
    for (lint, _) in MANDATORY_FORBID_LINTS
        .iter()
        .chain(EXTRA_FORBID_LINTS.iter())
    {
        parts.push(level_flag);
        parts.push(lint);
    }
    for extra in &cfg.extra_forbid {
        if !extra.trim().is_empty() {
            parts.push(level_flag);
            parts.push(extra.trim());
        }
    }
    parts.join("\x1f")
}

#[must_use]
pub fn render_snapshot_clippy_toml(cfg: &ClippyForceCfg) -> String {
    format!(
        "allow-unwrap-in-tests = {}\n\
allow-expect-in-tests = {}\n\
allow-panic-in-tests = {}\n\
allow-indexing-slicing-in-tests = {}\n\
allow-dbg-in-tests = false\n\
cognitive-complexity-threshold = {}\n\
too-many-lines-threshold = {}\n\
too-many-arguments-threshold = {}\n\
max-fn-params-bools = {}\n\
max-struct-bools = {}\n",
        cfg.allow_unwrap_in_tests(),
        cfg.allow_expect_in_tests(),
        cfg.allow_panic_in_tests(),
        cfg.allow_indexing_slicing_in_tests(),
        cfg.cognitive_complexity_max,
        cfg.fn_lines_max,
        cfg.fn_args_max,
        cfg.fn_bool_params_max,
        cfg.struct_bool_fields_max
    )
}

pub fn run_forced_clippy(
    root: &Path,
    cfg: &ClippyForceCfg,
    packages: &[String],
    offline: bool,
) -> Result<Vec<RattleDiagnostic>, String> {
    let conf_dir = TempDir::new().map_err(|err| format!("temp clippy dir: {err}"))?;
    let conf_path = conf_dir.path().join("clippy.toml");
    std::fs::write(&conf_path, render_snapshot_clippy_toml(cfg))
        .map_err(|err| format!("write snapshot clippy.toml: {err}"))?;

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root);
    for key in SCRUBBED_ENV_VARS {
        cmd.env_remove(key);
    }
    cmd.env("CLIPPY_CONF_DIR", conf_dir.path());
    // [Domain Why]: Use -D (not -F) so proc-macro internal #[allow(clippy::...)] compiles;
    // user-authored #[allow]/#[expect] are unconditionally blocked by Tier 0 RG-TRUST-004.
    cmd.env("CARGO_ENCODED_RUSTFLAGS", build_encoded_deny_flags(cfg));
    cmd.args([
        "clippy",
        "--all-targets",
        "--no-deps",
        "--message-format=json",
    ]);
    if packages.is_empty() {
        cmd.arg("--workspace");
    } else {
        for pkg in packages {
            cmd.arg("-p").arg(pkg);
        }
    }
    if offline {
        cmd.arg("--offline");
    }
    let out = cmd
        .output()
        .map_err(|err| format!("failed to spawn cargo clippy: {err}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let diags = parse_clippy_json_to_rattle(&stdout);
    if !out.status.success() && diags.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or("cargo clippy failed");
        return Ok(vec![RattleDiagnostic {
            rule_id: "RG-CLIPPY-008".to_owned(),
            exit_code: RattleExitCode::ClippyForbid.code(),
            file: "workspace".to_owned(),
            line: 1,
            col: 1,
            message: first.trim().to_owned(),
            fix: "resolve compiler or Clippy error reported in .rattle-gate/last_fail.log"
                .to_owned(),
        }]);
    }
    Ok(diags)
}

#[must_use]
pub fn parse_clippy_json_to_rattle(raw_jsonl: &str) -> Vec<RattleDiagnostic> {
    let mut hard_errors = Vec::new();
    let mut lint_diags = Vec::new();
    let mut seen_hard = BTreeSet::new();
    let mut seen_lint = BTreeSet::new();
    for raw_line in raw_jsonl.lines() {
        let trimmed = raw_line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(Value::as_str).unwrap_or("");
        if level != "error" && level != "warning" {
            continue;
        }
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("rustc");
        let is_forced = is_forced_lint(code);
        if level != "error" && !is_forced {
            continue;
        }
        let text = msg
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("compiler diagnostic")
            .trim();
        let (file, line, col) = extract_span(msg);
        let is_rustc_err = level == "error" && (code.starts_with('E') || code == "rustc");
        let rule_id = map_lint_to_rule(code);
        let diag = RattleDiagnostic {
            rule_id: rule_id.to_owned(),
            exit_code: RattleExitCode::ClippyForbid.code(),
            file,
            line,
            col,
            message: format!("forbidden lint '{code}' — {text}"),
            fix: "resolve root compiler/Clippy diagnostic without #[allow]".to_owned(),
        };
        let dedup_key = (
            diag.rule_id.clone(),
            diag.file.clone(),
            diag.line,
            diag.col,
            diag.message.clone(),
        );
        if is_rustc_err {
            if seen_hard.insert(dedup_key) {
                hard_errors.push(diag);
            }
        } else if seen_lint.insert(dedup_key) {
            lint_diags.push(diag);
        }
    }
    if hard_errors.is_empty() {
        lint_diags
    } else {
        hard_errors
    }
}

fn is_forced_lint(code: &str) -> bool {
    MANDATORY_FORBID_LINTS
        .iter()
        .chain(EXTRA_FORBID_LINTS.iter())
        .any(|(lint, _)| *lint == code)
}

fn map_lint_to_rule(code: &str) -> &'static str {
    for (lint, rule) in MANDATORY_FORBID_LINTS
        .iter()
        .chain(EXTRA_FORBID_LINTS.iter())
    {
        if *lint == code {
            return rule;
        }
    }
    "RG-CLIPPY-008"
}

fn extract_span(msg: &Value) -> (String, usize, usize) {
    let spans = msg
        .get("spans")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let primary = spans
        .iter()
        .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| spans.first());
    let Some(sp) = primary else {
        return ("<unknown>".to_owned(), 1, 1);
    };
    let file = sp
        .get("file_name")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .replace('\\', "/");
    let line = sp
        .get("line_start")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    let col = sp
        .get("column_start")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    (file, line, col)
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodes_forbid_flags_and_maps_clippy_json() {
        use super::{build_encoded_forbid_flags, parse_clippy_json_to_rattle};
        use crate::policy::ClippyForceCfg;
        let encoded = build_encoded_forbid_flags(&ClippyForceCfg::default());
        assert!(encoded.contains("-F\x1fclippy::unwrap_used"));
        assert!(encoded.contains("-F\x1fclippy::ptr_arg"));
        assert!(encoded.contains("-F\x1fclippy::cognitive_complexity"));
        let sample = r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"clippy::unwrap_used"},"message":"used `unwrap()`","spans":[{"file_name":"src/a.rs","line_start":7,"column_start":12,"is_primary":true}]}}"#;
        let diags = parse_clippy_json_to_rattle(sample);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "RG-CLIPPY-001");
        assert_eq!(diags[0].exit_code, 11);
    }
}
