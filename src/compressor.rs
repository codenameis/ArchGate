mod clippy;
pub mod clippy_force;
mod mutants;
mod mutants_log;
mod mutants_redundancy;
mod process;
mod scope;
mod test_slicer;

use std::io::ErrorKind;
use std::path::PathBuf;

use thiserror::Error;

use tempfile::TempDir;

use crate::graph::{self, GraphError};
use crate::policy::{PolicyError, VerifiedReceipt};
use crate::vcs::{self, GitMode, VcsError};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

pub use crate::policy::{NetworkMode, ToolStrictness};
pub use clippy::{CompressedDiagnostics, compress_cargo_json};
use mutants::summarize_mutant_outcomes;
pub use mutants::{
    MutantEvalReport, MutantException, MutantOutcome, MutantStatus, evaluate_mutant_outcomes,
    is_mutant_excepted, parse_mutant_exceptions, parse_mutants_outcomes_json,
};
pub use mutants_log::diff_intersects_prod_fn_body;
pub use process::MutantsOptions;
pub use scope::{
    CargoScope, ScopeInput, ScopeKind, StrictVerifyMode, WorkspaceScopeMode,
    append_cargo_offline_args, append_deny_offline_args, append_mutants_offline_args,
    compress_ast_grep_json, compress_fmt_check, resolve_cargo_scope,
};
pub use test_slicer::{SlicedTestFailure, SlicedTestOutput, slice_test_output};

use process::{
    combined_output, execute_mutants_cmd, resolve_context_with_ctx, retry_timed_out_mutants,
    run_cmd, run_cmd_owned, run_optional_ast_grep_failed, write_fail_log,
};
use scope::scoped_lib_packages;

use cargo_metadata::Metadata;

pub fn run_fast_checks(
    paths: &WorkspacePaths,
    opts: &FastOptions,
) -> Result<CompressorResult, CompressorError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    run_fast_checks_with_ctx(paths, opts, &ctx)
}

pub(crate) fn run_fast_checks_with_ctx(
    paths: &WorkspacePaths,
    opts: &FastOptions,
    ctx: &vcs::WorkspaceContext,
) -> Result<CompressorResult, CompressorError> {
    let fmt_out = run_cmd(paths, "cargo", &["fmt", "--all", "--", "--check"])?;
    if !fmt_out.status.success() {
        let raw = combined_output(&fmt_out);
        write_fail_log(paths, &raw)?;
        let summary = compress_fmt_check(&raw, &paths.root, opts.max_issues);
        return Ok(CompressorResult {
            exit_code: 1,
            output: ensure_trailing_newline(summary),
            skipped_tools: Vec::new(),
        });
    }

    let (_, cargo_scope) = resolve_context_with_ctx(paths, ctx, opts.scope_mode, ScopeKind::Fast)?;
    let mut clippy_args = vec!["clippy".to_owned()];
    clippy_args.extend(cargo_scope.to_cargo_args());
    clippy_args.extend([
        "--all-targets".to_owned(),
        "--message-format=json".to_owned(),
    ]);
    append_cargo_offline_args(&mut clippy_args, opts.network);
    clippy_args.extend(["--".to_owned(), "-D".to_owned(), "warnings".to_owned()]);

    let clippy_out = run_cmd_owned(paths, "cargo", &clippy_args, None)?;
    let stdout = String::from_utf8_lossy(&clippy_out.stdout);
    let compressed = compress_cargo_json(&stdout, opts.max_issues);
    if !clippy_out.status.success() || compressed.has_errors {
        let raw = combined_output(&clippy_out);
        write_fail_log(paths, &raw)?;
        let text = if compressed.rendered.is_empty() {
            "cargo clippy failed (raw: .archgate/last_fail.log)".to_owned()
        } else {
            compressed.rendered
        };
        return Ok(CompressorResult {
            exit_code: 1,
            output: ensure_trailing_newline(text),
            skipped_tools: Vec::new(),
        });
    }

    let mut skipped_tools = Vec::new();
    if opts.enable_ast_grep {
        if !probe_tool_ok(&paths.root, "ast-grep", &["--version"]) {
            if opts.strict_tools == ToolStrictness::Strict {
                return Ok(missing_tool_result("ast-grep", ToolStrictness::Strict));
            }
            skipped_tools.push("ast-grep".to_owned());
        } else if let Some(fail_msg) = run_optional_ast_grep_failed(paths, opts.max_issues)? {
            return Ok(CompressorResult {
                exit_code: 1,
                output: ensure_trailing_newline(fail_msg),
                skipped_tools: Vec::new(),
            });
        }
    }

    clear_fail_log(paths)?;
    Ok(CompressorResult {
        exit_code: 0,
        output: "OK\n".to_owned(),
        skipped_tools,
    })
}

pub fn run_verify_checks(
    paths: &WorkspacePaths,
    opts: &VerifyOptions,
) -> Result<CompressorResult, CompressorError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    run_verify_checks_with_ctx(paths, opts, &ctx)
}

pub(crate) fn run_verify_checks_with_ctx(
    paths: &WorkspacePaths,
    opts: &VerifyOptions,
    ctx: &vcs::WorkspaceContext,
) -> Result<CompressorResult, CompressorError> {
    let (policy, cargo_scope) =
        resolve_context_with_ctx(paths, ctx, opts.scope_mode, ScopeKind::Verify)?;
    let metadata = &ctx.metadata;
    let mut skipped_tools = Vec::new();
    let has_nextest = probe_tool_ok(&paths.root, "cargo", &["nextest", "--version"]);
    if !has_nextest {
        skipped_tools.push("cargo-nextest".to_owned());
        if opts.strict_tools == ToolStrictness::Strict {
            return Ok(CompressorResult {
                exit_code: 1,
                output: "missing required tool: cargo-nextest\n".to_owned(),
                skipped_tools,
            });
        }
    }

    let mut test_args = if has_nextest {
        vec![
            "nextest".to_owned(),
            "run".to_owned(),
            "--no-tests=pass".to_owned(),
        ]
    } else {
        vec!["test".to_owned(), "-q".to_owned()]
    };
    test_args.extend(cargo_scope.to_cargo_args());
    append_cargo_offline_args(&mut test_args, opts.network);

    let test_out = run_cmd_owned(paths, "cargo", &test_args, None)?;
    if !test_out.status.success() {
        let raw = combined_output(&test_out);
        write_fail_log(paths, &raw)?;
        let sliced = slice_test_output(&raw, opts.max_fail_lines, opts.max_assert_chars);
        return Ok(CompressorResult {
            exit_code: 1,
            output: ensure_trailing_newline(sliced.rendered),
            skipped_tools,
        });
    }

    if let Some(fail) = run_doc_checks(paths, metadata, &cargo_scope, opts, &skipped_tools)? {
        return Ok(fail);
    }

    clear_fail_log(paths)?;
    if paths.should_write_repo_logs() {
        let receipt = VerifiedReceipt {
            head_oid: paths.read_head_oid()?,
            tree_sha256: paths.compute_tree_sha256(&policy.receipt_extra_globs)?,
            policy_mode: policy.policy_mode,
            passed_checks: vec!["verify".to_owned()],
        };
        workspace::write_json_atomic(&paths.verified_receipt, &receipt)?;
    }

    Ok(CompressorResult {
        exit_code: 0,
        output: "OK\n".to_owned(),
        skipped_tools,
    })
}

pub fn run_mutants_check(
    paths: &WorkspacePaths,
    opts: &MutantsOptions,
) -> Result<CompressorResult, CompressorError> {
    let summary = run_mutants_summary(paths, opts, &[])?;
    if summary.tool_missing {
        return Ok(missing_tool_result("cargo-mutants", opts.strict_tools));
    }
    Ok(CompressorResult {
        exit_code: u8::from(summary.survived > 0 || summary.redundant_new_tests > 0),
        output: ensure_trailing_newline(summary.output),
        skipped_tools: Vec::new(),
    })
}

pub fn run_mutants_summary(
    paths: &WorkspacePaths,
    opts: &MutantsOptions,
    extra_exceptions: &[crate::policy::RattleMutantException],
) -> Result<MutantRunSummary, CompressorError> {
    if !probe_tool_ok(&paths.root, "cargo", &["mutants", "--version"]) {
        return Ok(MutantRunSummary::missing_tool());
    }
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    let base_ref = opts.base_ref.as_deref().unwrap_or("HEAD");
    let dirty_files = ctx.vcs.dirty_files_since(paths, base_ref)?;
    let dirty_pkgs =
        vcs::dirty_packages_and_rdeps_with_metadata(paths, &ctx.metadata, &dirty_files)?;
    let mutants_pkgs = match resolve_cargo_scope(&ScopeInput {
        kind: ScopeKind::Fast,
        scope_mode: WorkspaceScopeMode::DiffDirty,
        dirty_files: &dirty_files,
        dirty_packages: &dirty_pkgs,
        receipt_extra_globs: &[],
    })
    .unwrap_or(CargoScope::Workspace)
    {
        CargoScope::Packages(pkgs) => pkgs,
        CargoScope::Workspace => Vec::new(),
    };
    let diff = ctx.vcs.unified_diff_since(paths, base_ref)?;
    let tmp = TempDir::new().map_err(|source| CompressorError::Io {
        path: paths.root.clone(),
        source,
    })?;
    let diff_path = tmp.path().join("changes.diff");
    let out_dir = tmp.path().join("mutants_out");
    std::fs::write(&diff_path, &diff).map_err(|source| CompressorError::Io {
        path: diff_path.clone(),
        source,
    })?;
    let mut_ctx = process::MutantsRunCtx {
        paths,
        diff_path: &diff_path,
        opts,
        packages: &mutants_pkgs,
    };
    let mut outcomes_with_killers = execute_mutants_cmd(&mut_ctx, &out_dir, None)?;
    retry_timed_out_mutants(&mut_ctx, tmp.path(), &mut outcomes_with_killers)?;
    let outcomes: Vec<MutantOutcome> = outcomes_with_killers
        .iter()
        .map(|item| item.outcome.clone())
        .collect();
    let exceptions_path = paths.root.join(".archgate").join("mutant_exceptions.toml");
    let mut exceptions = match std::fs::read_to_string(&exceptions_path) {
        Ok(raw) => parse_mutant_exceptions(&raw)?,
        Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
        Err(source) => {
            return Err(CompressorError::Io {
                path: exceptions_path,
                source,
            });
        }
    };
    append_extra_mutant_exceptions(&mut exceptions, extra_exceptions);
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)?;
    let report =
        evaluate_mutant_outcomes(&outcomes, &exceptions, &diff, &graph, opts.strict_verify);
    let mut summary = summarize_mutant_outcomes(&outcomes, &exceptions, report.output);
    if opts.flag_redundant_zero_kill_tests && summary.survived == 0 {
        attach_redundant_new_tests(
            paths,
            &ctx,
            base_ref,
            &dirty_files,
            &outcomes_with_killers,
            &mut summary,
        )?;
    }
    Ok(summary)
}

fn attach_redundant_new_tests(
    paths: &WorkspacePaths,
    ctx: &vcs::WorkspaceContext,
    base_ref: &str,
    dirty_files: &std::collections::BTreeSet<String>,
    outcomes: &[mutants::MutantOutcomeWithKillers],
    summary: &mut MutantRunSummary,
) -> Result<(), CompressorError> {
    let added = mutants_redundancy::collect_added_tests_in_diff(paths, ctx, base_ref, dirty_files)?;
    let redundant = mutants_redundancy::detect_redundant_zero_kill_tests(outcomes, &added);
    if !redundant.is_empty() {
        let lines: Vec<String> = redundant
            .iter()
            .map(|t| {
                format!(
                    "[RG-TEST-004] {}:{}:1: redundant new test '{}' uniquely kills 0 mutants | fix: strengthen assertions to cover an uncovered mutant or remove duplicate test",
                    t.file, t.line, t.qualified
                )
            })
            .collect();
        summary.redundant_new_tests = lines.len();
        summary.output = lines.join("\n") + "\n";
        summary.redundant_diagnostics = lines;
    }
    Ok(())
}

pub fn run_deny_check(
    paths: &WorkspacePaths,
    opts: &DenyOptions,
) -> Result<CompressorResult, CompressorError> {
    if !probe_tool_ok(&paths.root, "cargo", &["deny", "--version"]) {
        return Ok(missing_tool_result("cargo-deny", opts.strict_tools));
    }

    let mut args = vec!["deny".to_owned()];
    append_deny_offline_args(&mut args, opts.network);
    args.push("check".to_owned());
    let out = run_cmd_owned(paths, "cargo", &args, None)?;
    if out.status.success() {
        Ok(CompressorResult {
            exit_code: 0,
            output: "OK\n".to_owned(),
            skipped_tools: Vec::new(),
        })
    } else {
        let raw = combined_output(&out);
        write_fail_log(paths, &raw)?;
        Ok(CompressorResult {
            exit_code: 1,
            output: "cargo deny check failed (raw: .archgate/last_fail.log)\n".to_owned(),
            skipped_tools: Vec::new(),
        })
    }
}

fn run_doc_checks(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    scope: &CargoScope,
    opts: &VerifyOptions,
    skipped_tools: &[String],
) -> Result<Option<CompressorResult>, CompressorError> {
    let lib_pkgs = scoped_lib_packages(metadata, scope);
    if lib_pkgs.is_empty() {
        return Ok(None);
    }

    let doc_scope_args: Vec<String> = lib_pkgs
        .into_iter()
        .flat_map(|pkg| ["-p".to_owned(), pkg])
        .collect();

    let mut doctest_args = vec!["test".to_owned(), "--doc".to_owned()];
    doctest_args.extend(doc_scope_args.iter().cloned());
    append_cargo_offline_args(&mut doctest_args, opts.network);
    let doctest_out = run_cmd_owned(paths, "cargo", &doctest_args, None)?;
    if !doctest_out.status.success() {
        let raw = combined_output(&doctest_out);
        write_fail_log(paths, &raw)?;
        let sliced = slice_test_output(&raw, opts.max_fail_lines, opts.max_assert_chars);
        return Ok(Some(CompressorResult {
            exit_code: 1,
            output: ensure_trailing_newline(sliced.rendered),
            skipped_tools: skipped_tools.to_vec(),
        }));
    }

    let mut doc_args = vec![
        "doc".to_owned(),
        "--no-deps".to_owned(),
        "--message-format=json".to_owned(),
    ];
    doc_args.extend(doc_scope_args);
    append_cargo_offline_args(&mut doc_args, opts.network);

    let existing_flags = std::env::var("RUSTDOCFLAGS").unwrap_or_default();
    let merged_flags = if existing_flags.trim().is_empty() {
        "-D warnings".to_owned()
    } else {
        format!("{existing_flags} -D warnings")
    };
    let doc_out = run_cmd_owned(paths, "cargo", &doc_args, Some(&merged_flags))?;
    let stdout = String::from_utf8_lossy(&doc_out.stdout);
    let compressed = compress_cargo_json(&stdout, opts.max_issues);
    if !doc_out.status.success() || compressed.has_errors {
        let raw = combined_output(&doc_out);
        write_fail_log(paths, &raw)?;
        return Ok(Some(CompressorResult {
            exit_code: 1,
            output: ensure_trailing_newline(compressed.rendered),
            skipped_tools: skipped_tools.to_vec(),
        }));
    }
    Ok(None)
}

fn probe_tool_ok(root: &std::path::Path, program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn clear_fail_log(paths: &WorkspacePaths) -> Result<(), CompressorError> {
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

fn ensure_trailing_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

pub struct MutantRunSummary {
    pub tool_missing: bool,
    pub total: usize,
    pub caught: usize,
    pub excepted: usize,
    pub survived: usize,
    pub redundant_new_tests: usize,
    pub redundant_diagnostics: Vec<String>,
    pub output: String,
}

impl MutantRunSummary {
    #[must_use]
    pub fn missing_tool() -> Self {
        Self {
            tool_missing: true,
            total: 0,
            caught: 0,
            excepted: 0,
            survived: 0,
            redundant_new_tests: 0,
            redundant_diagnostics: Vec::new(),
            output: "missing required tool: cargo-mutants\n".to_owned(),
        }
    }
}

fn append_extra_mutant_exceptions(
    exceptions: &mut Vec<MutantException>,
    extra_exceptions: &[crate::policy::RattleMutantException],
) {
    for ex in extra_exceptions {
        exceptions.push(MutantException {
            file: ex.file.clone(),
            function: ex.function.clone(),
            replacement: ex.replacement.clone(),
            reason: ex.reason.clone(),
        });
    }
}

fn missing_tool_result(tool: &str, strict: crate::policy::ToolStrictness) -> CompressorResult {
    let is_strict = strict == crate::policy::ToolStrictness::Strict;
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

pub mod deep_flow {
    use serde::{Deserialize, Serialize};
    use std::io::{BufRead, Write};
    use thiserror::Error;
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FlowQuery {
        pub schema_version: String,
        pub workspace_root: String,
        pub crate_name: String,
        pub target_functions: Vec<String>,
        pub budget_ms: u64,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ParamFlowFact {
        pub fn_path: String,
        pub param_name: String,
        pub reaches_return: bool,
        pub reaches_state_mutation: bool,
        pub pure_passthrough_callees: Vec<String>,
        pub aliasing_escapes: Vec<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FlowFacts {
        pub schema_version: String,
        pub provider_id: String,
        pub param_flows: Vec<ParamFlowFact>,
        pub unresolved_symbols: Vec<String>,
    }
    #[derive(Debug, Error)]
    pub enum FlowError {
        #[error("deep flow provider timeout after {0} ms")]
        Timeout(u64),
        #[error("deep flow protocol error: {0}")]
        Protocol(String),
        #[error("deep flow provider exited with status {0}")]
        ProcessFailure(i32),
    }
    pub trait DeepFlowAnalyzer: Send + Sync {
        fn provider_id(&self) -> &str;
        fn analyze_crate(&self, query: &FlowQuery) -> Result<FlowFacts, FlowError>;
    }
    pub struct StdioDeepFlowProvider {
        id: String,
        executable: String,
    }
    impl StdioDeepFlowProvider {
        #[must_use]
        pub fn new(id: impl Into<String>, executable: impl Into<String>) -> Self {
            Self {
                id: id.into(),
                executable: executable.into(),
            }
        }
    }
    impl DeepFlowAnalyzer for StdioDeepFlowProvider {
        fn provider_id(&self) -> &str {
            &self.id
        }
        fn analyze_crate(&self, query: &FlowQuery) -> Result<FlowFacts, FlowError> {
            let mut child = std::process::Command::new(&self.executable)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| FlowError::Protocol(format!("spawn failed: {e}")))?;
            let line =
                serde_json::to_string(query).map_err(|e| FlowError::Protocol(e.to_string()))?;
            if let Some(mut stdin) = child.stdin.take() {
                writeln!(stdin, "{line}").map_err(|e| FlowError::Protocol(e.to_string()))?;
            }
            let mut response = String::new();
            if let Some(stdout) = child.stdout.take() {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                std::thread::spawn(move || {
                    let mut buf = String::new();
                    let res = std::io::BufReader::new(stdout)
                        .read_line(&mut buf)
                        .map(|_| buf);
                    let _sent = tx.try_send(res);
                });
                match rx.recv_timeout(std::time::Duration::from_millis(query.budget_ms.max(1))) {
                    Ok(Ok(out)) => response = out,
                    Ok(Err(e)) => return Err(FlowError::Protocol(e.to_string())),
                    Err(_) => {
                        drop(child.kill());
                        drop(child.wait());
                        return Err(FlowError::Timeout(query.budget_ms));
                    }
                }
            }
            let status = child
                .wait()
                .map_err(|e| FlowError::Protocol(e.to_string()))?;
            if !status.success() {
                return Err(FlowError::ProcessFailure(status.code().unwrap_or(1)));
            }
            serde_json::from_str(&response).map_err(|e| FlowError::Protocol(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NetworkMode;
    use super::scope::{
        append_cargo_offline_args, append_deny_offline_args, append_mutants_offline_args,
        compress_fmt_check,
    };
    use std::path::Path;

    #[test]
    fn offline_flag_helpers_and_fmt_compression_work() {
        let mut cargo_args = Vec::new();
        append_cargo_offline_args(&mut cargo_args, NetworkMode::Offline);
        assert_eq!(cargo_args, vec!["--offline", "--locked"]);

        let mut mutant_args = Vec::new();
        append_mutants_offline_args(&mut mutant_args, NetworkMode::Offline);
        assert_eq!(
            mutant_args,
            vec!["--cargo-arg=--offline", "--cargo-arg=--locked"]
        );

        let mut deny_args = Vec::new();
        append_deny_offline_args(&mut deny_args, NetworkMode::Offline);
        assert_eq!(deny_args, vec!["--offline"]);

        let fmt_raw =
            "Diff in C:\\repo\\src\\a.rs at line 4:\nDiff in C:\\repo\\src\\a.rs at line 9:\n";
        let compact = compress_fmt_check(fmt_raw, Path::new(r"C:\repo"), 12);
        assert_eq!(compact, "FMT src/a.rs\nfix: cargo fmt --all");
    }
}
