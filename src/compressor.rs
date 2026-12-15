pub mod clippy;
pub mod mutants;
mod process;
pub mod scope;
pub mod test_slicer;

use std::io::ErrorKind;
use std::path::Path;

use cargo_metadata::Metadata;
use tempfile::TempDir;

use crate::graph;
use crate::policy::VerifiedReceipt;
use crate::vcs;
use crate::workspace::{self, WorkspacePaths};

pub use clippy::{CompressedDiagnostics, compress_cargo_json};
pub use mutants::{
    MutantEvalReport, MutantException, MutantOutcome, MutantStatus, diff_intersects_prod_fn_body,
    evaluate_mutant_outcomes, is_mutant_excepted, parse_mutant_exceptions,
    parse_mutants_outcomes_json,
};
pub use process::{
    CompressorError, CompressorResult, DenyOptions, FastOptions, MutantsOptions, VerifyOptions,
};
pub use scope::{
    CargoScope, NetworkMode, ScopeInput, ScopeKind, StrictVerifyMode, ToolStrictness,
    WorkspaceScopeMode, append_cargo_offline_args, append_deny_offline_args,
    append_mutants_offline_args, compress_ast_grep_json, compress_fmt_check, resolve_cargo_scope,
};
pub use test_slicer::{SlicedTestFailure, SlicedTestOutput, slice_test_output};

use process::{
    clear_fail_log, combined_output, ensure_trailing_newline, escape_regex_literal, probe_tool_ok,
    read_mutants_outcomes, resolve_context, run_cmd, run_cmd_owned, write_fail_log,
};
use scope::scoped_lib_packages;

#[must_use]
pub const fn zone_name() -> &'static str {
    "L2_engines"
}

pub fn run_fast_checks(
    paths: &WorkspacePaths,
    opts: &FastOptions,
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

    let (_, _, cargo_scope) =
        resolve_context(paths, opts.git_mode, opts.scope_mode, ScopeKind::Fast)?;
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
    let (policy, metadata, cargo_scope) =
        resolve_context(paths, opts.git_mode, opts.scope_mode, ScopeKind::Verify)?;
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

    if let Some(fail) = run_doc_checks(paths, &metadata, &cargo_scope, opts, &skipped_tools)? {
        return Ok(fail);
    }

    clear_fail_log(paths)?;
    let receipt = VerifiedReceipt {
        head_oid: paths.read_head_oid()?,
        tree_sha256: paths.compute_tree_sha256(&policy.receipt_extra_globs)?,
        policy_mode: policy.policy_mode,
        passed_checks: vec!["verify".to_owned()],
    };
    workspace::write_json_atomic(&paths.verified_receipt, &receipt)?;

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
    if !probe_tool_ok(&paths.root, "cargo", &["mutants", "--version"]) {
        return Ok(missing_tool_result("cargo-mutants", opts.strict_tools));
    }

    let vcs_backend = vcs::probe_vcs(paths, opts.git_mode)?;
    let diff = vcs_backend.unified_diff(paths)?;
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

    let mut outcomes = execute_mutants_cmd(paths, &diff_path, &out_dir, opts, None)?;
    retry_timed_out_mutants(paths, &diff_path, tmp.path(), opts, &mut outcomes)?;

    let exceptions_path = paths.root.join(".archgate").join("mutant_exceptions.toml");
    let exceptions = match std::fs::read_to_string(&exceptions_path) {
        Ok(raw) => parse_mutant_exceptions(&raw)?,
        Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
        Err(source) => {
            return Err(CompressorError::Io {
                path: exceptions_path,
                source,
            });
        }
    };
    let graph = graph::analyze_workspace(paths)?;
    let report =
        evaluate_mutant_outcomes(&outcomes, &exceptions, &diff, &graph, opts.strict_verify);

    Ok(CompressorResult {
        exit_code: report.exit_code,
        output: ensure_trailing_newline(report.output),
        skipped_tools: Vec::new(),
    })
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

fn missing_tool_result(tool: &str, strict: ToolStrictness) -> CompressorResult {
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

fn run_optional_ast_grep_failed(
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

fn execute_mutants_cmd(
    paths: &WorkspacePaths,
    diff_path: &Path,
    out_dir: &Path,
    opts: &MutantsOptions,
    retry_filter: Option<&str>,
) -> Result<Vec<MutantOutcome>, CompressorError> {
    let mut args = vec![
        "mutants".to_owned(),
        "--in-diff".to_owned(),
        diff_path.to_string_lossy().into_owned(),
        "-o".to_owned(),
        out_dir.to_string_lossy().into_owned(),
        "--timeout".to_owned(),
        opts.timeout_secs.to_string(),
    ];
    if retry_filter.is_some() {
        args.push("-j".to_owned());
        args.push("1".to_owned());
    } else if let Some(jobs) = opts.jobs {
        args.push("-j".to_owned());
        args.push(jobs.to_string());
    }
    if let Some(re) = retry_filter {
        args.push("--re".to_owned());
        args.push(escape_regex_literal(re));
    }
    append_mutants_offline_args(&mut args, opts.network);

    let out = run_cmd_owned(paths, "cargo", &args, None)?;
    read_mutants_outcomes(out_dir, &out)
}

fn retry_timed_out_mutants(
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

#[cfg(test)]
mod tests {
    use super::scope::{
        NetworkMode, append_cargo_offline_args, append_deny_offline_args,
        append_mutants_offline_args, compress_fmt_check,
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

    #[test]
    fn w2_mutants_regex_escape_and_missing_outcomes_includes_stderr() {
        use std::process::Command;

        use tempfile::TempDir;

        use super::CompressorError;
        use super::process::{escape_regex_literal, read_mutants_outcomes};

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
}
