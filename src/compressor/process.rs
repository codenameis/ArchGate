use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use thiserror::Error;

use crate::graph::GraphError;
use crate::policy::{self, BoundariesPolicy, NetworkMode, PolicyError, ToolStrictness};
use crate::vcs::{self, GitMode, VcsError, WorkspaceContext};
use crate::workspace::{self, WorkspaceError, WorkspacePaths, summarize_packages};

use super::mutants::{MutantOutcome, MutantStatus, parse_mutants_outcomes_json};

use super::scope::{
    CargoScope, ScopeInput, ScopeKind, StrictVerifyMode, WorkspaceScopeMode,
    append_mutants_offline_args, compress_ast_grep_json, resolve_cargo_scope,
};

#[derive(Debug, Error)]
pub enum CompressorError {
    #[error("compressor I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("glob error: {0}")]
    Glob(#[from] globset::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cargo mutants --list failed (status {status:?}): {output}")]
    MutantsListFailed { status: Option<i32>, output: String },
    #[error("cargo mutants did not produce outcomes.json at {path}: {stderr}")]
    MutantsOutputMissing { path: PathBuf, stderr: String },
    #[error("command `{cmd}` failed to start: {source}")]
    Spawn {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastOptions {
    pub max_issues: usize,
    pub scope_mode: WorkspaceScopeMode,
    pub git_mode: GitMode,
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
    pub enable_ast_grep: bool,
}

impl Default for FastOptions {
    fn default() -> Self {
        Self {
            max_issues: 12,
            scope_mode: WorkspaceScopeMode::DiffDirty,
            git_mode: GitMode::Auto,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
            enable_ast_grep: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    pub max_issues: usize,
    pub max_fail_lines: usize,
    pub max_assert_chars: usize,
    pub scope_mode: WorkspaceScopeMode,
    pub git_mode: GitMode,
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_issues: 12,
            max_fail_lines: 15,
            max_assert_chars: 200,
            scope_mode: WorkspaceScopeMode::DiffDirty,
            git_mode: GitMode::Auto,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantsOptions {
    pub jobs: Option<usize>,
    pub timeout_secs: u64,
    pub max_mutants: usize,
    pub strict_tools: ToolStrictness,
    pub strict_verify: StrictVerifyMode,
    pub network: NetworkMode,
    pub git_mode: GitMode,
}

impl Default for MutantsOptions {
    fn default() -> Self {
        Self {
            jobs: None,
            timeout_secs: 60,
            max_mutants: 0,
            strict_tools: ToolStrictness::Lenient,
            strict_verify: StrictVerifyMode::Lenient,
            network: NetworkMode::Offline,
            git_mode: GitMode::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyOptions {
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
}

impl Default for DenyOptions {
    fn default() -> Self {
        Self {
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressorResult {
    pub exit_code: u8,
    pub output: String,
    pub skipped_tools: Vec<String>,
}

pub(super) fn resolve_context_with_ctx(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    scope_mode: WorkspaceScopeMode,
    kind: ScopeKind,
) -> Result<(BoundariesPolicy, CargoScope), CompressorError> {
    let pkg_summaries = summarize_packages(&ctx.metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;
    let dirty_files = ctx.vcs.dirty_files(paths)?;
    let dirty_pkgs =
        vcs::dirty_packages_and_rdeps_with_metadata(paths, &ctx.metadata, &dirty_files)?;
    let scope = resolve_cargo_scope(&ScopeInput {
        kind,
        scope_mode,
        dirty_files: &dirty_files,
        dirty_packages: &dirty_pkgs,
        receipt_extra_globs: &policy.receipt_extra_globs,
    })?;
    Ok((policy, scope))
}

pub(super) fn probe_tool_ok(root: &Path, program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(super) fn run_cmd(
    paths: &WorkspacePaths,
    program: &str,
    args: &[&str],
) -> Result<Output, CompressorError> {
    Command::new(program)
        .args(args)
        .current_dir(&paths.root)
        .output()
        .map_err(|source| CompressorError::Spawn {
            cmd: format!("{program} {}", args.join(" ")),
            source,
        })
}

pub(super) fn run_cmd_owned(
    paths: &WorkspacePaths,
    program: &str,
    args: &[String],
    rustdocflags: Option<&str>,
) -> Result<Output, CompressorError> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(&paths.root);
    if let Some(flags) = rustdocflags {
        cmd.env("RUSTDOCFLAGS", flags);
    }
    cmd.output().map_err(|source| CompressorError::Spawn {
        cmd: format!("{program} {}", args.join(" ")),
        source,
    })
}

pub(super) fn combined_output(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.into_owned(),
        (true, false) => stderr.into_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

pub(super) fn write_fail_log(paths: &WorkspacePaths, raw: &str) -> Result<(), CompressorError> {
    if !paths.should_write_repo_logs() {
        return Ok(());
    }
    workspace::write_bytes_atomic(&paths.last_fail_log, raw.as_bytes()).map_err(Into::into)
}

pub(super) fn clear_fail_log(paths: &WorkspacePaths) -> Result<(), CompressorError> {
    if !paths.should_write_repo_logs() {
        return Ok(());
    }
    match std::fs::remove_file(&paths.last_fail_log) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CompressorError::Io {
            path: paths.last_fail_log.clone(),
            source,
        }),
    }
}

pub(super) fn ensure_trailing_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn escape_regex_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(super) fn missing_tool_result(tool: &str, strict: ToolStrictness) -> CompressorResult {
    let is_strict = strict == ToolStrictness::Strict;
    CompressorResult {
        exit_code: u8::from(is_strict),
        output: if is_strict {
            format!("missing required tool: {tool}\n")
        } else {
            "OK\n".to_owned()
        },
        skipped_tools: vec![tool.to_owned()],
    }
}

pub(super) fn run_optional_ast_grep_failed(
    paths: &WorkspacePaths,
    max_issues: usize,
) -> Result<Option<String>, CompressorError> {
    if !paths.root.join("sgconfig.yml").is_file() && !paths.root.join("sgconfig.yaml").is_file() {
        return Ok(None);
    }
    let out = run_cmd(paths, "ast-grep", &["scan", "--json"])?;
    if !out.status.success() {
        let raw = combined_output(&out);
        write_fail_log(paths, &raw)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Ok(Some(compress_ast_grep_json(&stdout, max_issues)));
    }
    Ok(None)
}

pub(super) fn execute_mutants_cmd(
    paths: &WorkspacePaths,
    diff_path: &Path,
    out_dir: &Path,
    opts: &MutantsOptions,
    retry_filter: Option<&str>,
) -> Result<Vec<MutantOutcome>, CompressorError> {
    execute_mutants_with(diff_path, out_dir, opts, retry_filter, |args| {
        run_cmd_owned(paths, "cargo", args, None)
    })
}

fn execute_mutants_with<F>(
    diff_path: &Path,
    out_dir: &Path,
    opts: &MutantsOptions,
    retry_filter: Option<&str>,
    mut run_cargo: F,
) -> Result<Vec<MutantOutcome>, CompressorError>
where
    F: FnMut(&[String]) -> Result<Output, CompressorError>,
{
    let shard = if retry_filter.is_none() && opts.max_mutants > 0 {
        let diff = diff_path.to_string_lossy().into_owned();
        let mut list_args = ["mutants", "--in-diff", &diff, "--list"]
            .map(str::to_owned)
            .to_vec();
        append_mutants_offline_args(&mut list_args, opts.network);
        let list_out = run_cargo(&list_args)?;
        parse_mutant_list_shard(&list_out, opts.max_mutants)?
    } else {
        None
    };

    let args = build_mutants_cmd_args(diff_path, out_dir, opts, retry_filter, shard.as_deref());
    let out = run_cargo(&args)?;
    read_mutants_outcomes(out_dir, &out)
}

fn failure_detail(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return stderr;
    }
    let comb = combined_output(out);
    if comb.trim().is_empty() {
        format!("exit status: {}", out.status)
    } else {
        comb.trim().to_owned()
    }
}

fn parse_mutant_list_shard(
    list_out: &Output,
    max_mutants: usize,
) -> Result<Option<String>, CompressorError> {
    if !list_out.status.success() {
        return Err(CompressorError::MutantsListFailed {
            status: list_out.status.code(),
            output: failure_detail(list_out),
        });
    }
    let total = String::from_utf8_lossy(&list_out.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    Ok(compute_mutant_cap_shard(total, max_mutants))
}

fn compute_mutant_cap_shard(total_mutants: usize, max_mutants: usize) -> Option<String> {
    if max_mutants > 0 && total_mutants > max_mutants {
        Some(format!("0/{}", total_mutants.div_ceil(max_mutants)))
    } else {
        None
    }
}

fn build_mutants_cmd_args(
    diff_path: &Path,
    out_dir: &Path,
    opts: &MutantsOptions,
    retry_filter: Option<&str>,
    shard: Option<&str>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(14);
    args.extend(["mutants", "--in-diff"].map(str::to_owned));
    args.push(diff_path.to_string_lossy().into_owned());
    args.extend(["-o".to_owned(), out_dir.to_string_lossy().into_owned()]);
    args.extend(["--timeout".to_owned(), opts.timeout_secs.to_string()]);
    if retry_filter.is_some() {
        args.extend(["-j".to_owned(), "1".to_owned()]);
    } else if let Some(jobs) = opts.jobs {
        args.extend(["-j".to_owned(), jobs.to_string()]);
    }
    if let Some(re) = retry_filter {
        args.extend(["--re".to_owned(), escape_regex_literal(re)]);
    }
    if let Some(shard_spec) = shard {
        args.extend(["--shard", shard_spec, "--sharding", "slice"].map(str::to_owned));
    }
    append_mutants_offline_args(&mut args, opts.network);
    args
}

pub(super) fn retry_timed_out_mutants(
    paths: &WorkspacePaths,
    diff_path: &Path,
    tmp_root: &Path,
    opts: &MutantsOptions,
    outcomes: &mut [MutantOutcome],
) -> Result<(), CompressorError> {
    for (idx, item) in outcomes.iter_mut().enumerate() {
        if item.status != MutantStatus::Timeout {
            continue;
        }
        let retry_dir = tmp_root.join(format!("retry_{idx}"));
        let retried =
            execute_mutants_cmd(paths, diff_path, &retry_dir, opts, Some(&item.function))?;
        if let Some(updated) = retried.into_iter().find(|r| {
            r.file == item.file && r.function == item.function && r.replacement == item.replacement
        }) {
            item.status = updated.status;
        }
    }
    Ok(())
}

fn read_mutants_outcomes(
    out_dir: &Path,
    out: &Output,
) -> Result<Vec<MutantOutcome>, CompressorError> {
    let nested = out_dir.join("mutants.out").join("outcomes.json");
    let direct = out_dir.join("outcomes.json");
    let target = if nested.is_file() { nested } else { direct };
    let raw = match std::fs::read_to_string(&target) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(CompressorError::MutantsOutputMissing {
                path: target,
                stderr: failure_detail(out),
            });
        }
        Err(source) => {
            return Err(CompressorError::Io {
                path: target,
                source,
            });
        }
    };
    Ok(parse_mutants_outcomes_json(&raw)?)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use tempfile::TempDir;

    use super::{
        CompressorError, MutantsOptions, NetworkMode, build_mutants_cmd_args,
        compute_mutant_cap_shard, escape_regex_literal, read_mutants_outcomes,
    };

    #[test]
    fn w2_mutants_regex_escape_and_missing_outcomes_includes_stderr() {
        assert_eq!(
            escape_regex_literal("Foo::bar(a+b)[0]?*$"),
            r"Foo::bar\(a\+b\)\[0\]\?\*\$"
        );
        let tmp = TempDir::new().unwrap();
        let out = Command::new("cargo")
            .arg("--definitely-invalid-flag-xyz")
            .output()
            .unwrap();
        let err = read_mutants_outcomes(tmp.path(), &out).unwrap_err();
        match err {
            CompressorError::MutantsOutputMissing { stderr, .. } => {
                assert_ne!(stderr.trim(), "");
                assert!(stderr.contains("unexpected argument"), "stderr: {stderr}");
            }
            other => panic!("expected MutantsOutputMissing, got: {other:?}"),
        }
    }

    #[test]
    fn max_mutants_computes_slice_shard_and_omits_when_disabled() {
        assert_eq!(compute_mutant_cap_shard(10, 0), None);
        assert_eq!(compute_mutant_cap_shard(4, 5), None);
        assert_eq!(compute_mutant_cap_shard(10, 3), Some("0/4".to_owned()));

        let opts = MutantsOptions {
            max_mutants: 3,
            network: NetworkMode::Offline,
            ..MutantsOptions::default()
        };
        let args = build_mutants_cmd_args(
            Path::new("changes.diff"),
            Path::new("out"),
            &opts,
            None,
            Some("0/4"),
        );
        assert!(args.windows(2).any(|w| w == ["--shard", "0/4"]));
        assert!(args.windows(2).any(|w| w == ["--sharding", "slice"]));
    }

    #[test]
    fn r2_mutants_list_failure_is_fail_closed_and_outcomes_are_never_truncated() {
        use super::{MutantStatus, execute_mutants_with};
        use crate::compressor::mutants::evaluate_mutant_outcomes;
        use crate::compressor::scope::StrictVerifyMode;
        use crate::graph::WorkspaceGraph;

        let tmp = TempDir::new().unwrap();
        let diff_path = tmp.path().join("changes.diff");
        let out_dir = tmp.path().join("out");
        std::fs::write(&diff_path, "").unwrap();
        let opts = MutantsOptions {
            max_mutants: 2,
            network: NetworkMode::Offline,
            ..MutantsOptions::default()
        };

        let list_err = execute_mutants_with(&diff_path, &out_dir, &opts, None, |_| {
            Ok(Command::new("cargo")
                .arg("--definitely-invalid-list-flag-r2")
                .output()
                .unwrap())
        })
        .unwrap_err();
        match list_err {
            CompressorError::MutantsListFailed { output, .. } => {
                assert!(output.contains("unexpected argument"), "output: {output}");
            }
            other => panic!("expected MutantsListFailed, got: {other:?}"),
        }

        let ok_status = Command::new("cargo")
            .arg("--version")
            .output()
            .unwrap()
            .status;
        let json_body = serde_json::json!([
            {"file":"src/lib.rs","function":"f1","replacement":"0","line":1,"status":"caught"},
            {"file":"src/lib.rs","function":"f2","replacement":"1","line":2,"status":"caught"},
            {"file":"src/lib.rs","function":"f3","replacement":"2","line":3,"status":"missed"},
            {"file":"src/lib.rs","function":"f4","replacement":"3","line":4,"status":"timeout"}
        ])
        .to_string();
        let outcomes = execute_mutants_with(&diff_path, &out_dir, &opts, None, |args| {
            if args.iter().any(|a| a == "--list") {
                Ok(std::process::Output {
                    status: ok_status,
                    stdout: b"m1\nm2\nm3\nm4\n".to_vec(),
                    stderr: Vec::new(),
                })
            } else {
                std::fs::create_dir_all(&out_dir).unwrap();
                std::fs::write(out_dir.join("outcomes.json"), &json_body).unwrap();
                Ok(std::process::Output {
                    status: ok_status,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }
        })
        .unwrap();
        assert_eq!(outcomes.len(), 4);
        assert_eq!(
            outcomes.get(2).map(|o| o.status),
            Some(MutantStatus::Missed)
        );
        assert_eq!(
            outcomes.get(3).map(|o| o.status),
            Some(MutantStatus::Timeout)
        );

        let report = evaluate_mutant_outcomes(
            &outcomes,
            &[],
            "",
            &WorkspaceGraph::default(),
            StrictVerifyMode::Strict,
        );
        assert_eq!(report.exit_code, 2);
        assert_eq!(report.evaluated_count, 4);
        assert_eq!(report.missed.len(), 1);
        assert_eq!(report.timed_out.len(), 1);
    }
}
