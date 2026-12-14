use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use archgate::compressor::{
    CargoScope, FastOptions, MutantException, MutantOutcome, MutantStatus, NetworkMode, ScopeInput,
    ScopeKind, StrictVerifyMode, ToolStrictness, VerifyOptions, WorkspaceScopeMode,
    append_cargo_offline_args, append_deny_offline_args, append_mutants_offline_args,
    compress_ast_grep_json, compress_cargo_json, compress_fmt_check, evaluate_mutant_outcomes,
    parse_mutant_exceptions, parse_mutants_outcomes_json, resolve_cargo_scope, run_fast_checks,
    run_verify_checks, slice_test_output,
};
use archgate::graph::analyze_workspace;
use archgate::policy::VerifiedReceipt;
use archgate::vcs::{DirtyPackages, GitMode};
use archgate::workspace::WorkspacePaths;

use crate::fixtures::make_temp_crate;

#[test]
fn compressor_scope_promotion_offline_flags_and_fmt_compression() {
    let mut dirty = BTreeSet::from(["templates/hooks.json".to_owned()]);
    let pkgs = DirtyPackages {
        dirty_pkgs: BTreeSet::from(["crate_a".to_owned()]),
        transitive_workspace_rdeps: BTreeSet::from(["crate_b".to_owned()]),
    };
    let extra = vec!["templates/**".to_owned()];

    let fast_scope = resolve_cargo_scope(&ScopeInput {
        kind: ScopeKind::Fast,
        scope_mode: WorkspaceScopeMode::DiffDirty,
        dirty_files: &dirty,
        dirty_packages: &pkgs,
        receipt_extra_globs: &extra,
    })
    .unwrap();
    assert_eq!(fast_scope, CargoScope::Workspace);

    dirty = BTreeSet::from(["crates/a/src/lib.rs".to_owned()]);
    let member_verify = resolve_cargo_scope(&ScopeInput {
        kind: ScopeKind::Verify,
        scope_mode: WorkspaceScopeMode::DiffDirty,
        dirty_files: &dirty,
        dirty_packages: &pkgs,
        receipt_extra_globs: &extra,
    })
    .unwrap();
    assert_eq!(
        member_verify,
        CargoScope::Packages(vec!["crate_a".to_owned(), "crate_b".to_owned()])
    );

    let mut args = Vec::new();
    append_cargo_offline_args(&mut args, NetworkMode::Offline);
    append_mutants_offline_args(&mut args, NetworkMode::Offline);
    append_deny_offline_args(&mut args, NetworkMode::Offline);
    assert_eq!(
        args,
        vec![
            "--offline",
            "--locked",
            "--cargo-arg=--offline",
            "--cargo-arg=--locked",
            "--offline"
        ]
    );

    let mut mock_fmt = String::new();
    for ln in 1..=150 {
        writeln!(
            mock_fmt,
            "Diff in /repo/src/mod_a.rs at line {ln}:\n  -old\n  +new"
        )
        .unwrap();
    }
    let compressed = compress_fmt_check(&mock_fmt, Path::new("/repo"), 12);
    assert_eq!(compressed, "FMT src/mod_a.rs\nfix: cargo fmt --all");
}

#[test]
fn compressor_fast_writes_fmt_last_fail_log_on_unformatted_crate() {
    let tmp = make_temp_crate(
        "fmt_fail_demo",
        &[("src/lib.rs", "pub fn bad(   x:i32  )->i32{   x+1 }\n")],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_fast_checks(&paths, &FastOptions::default()).unwrap();
    assert_eq!(res.exit_code, 1);
    assert!(res.output.contains("FMT src/lib.rs"));
    assert!(res.output.contains("fix: cargo fmt --all"));
    assert!(!res.output.contains("->i32{"));
    let raw_log = std::fs::read_to_string(&paths.last_fail_log).unwrap();
    assert!(raw_log.contains("Diff in "));
}

#[test]
fn compressor_three_tier_causal_sort_clusters_and_suppresses_warnings() {
    let mut lines = Vec::new();
    lines.push(msg_json(
        "warning",
        Some("clippy::needless_return"),
        "unneeded return",
        "src/w.rs",
        2,
        1,
    ));
    for idx in 0..15 {
        lines.push(msg_json(
            "error",
            Some("E0308"),
            &format!("mismatched types: expected `T{idx}`, found `u32`"),
            "src/types.rs",
            10 + idx,
            5,
        ));
    }
    for idx in 1..20 {
        lines.push(msg_json(
            "warning",
            Some("dead_code"),
            &format!("unused fn w{idx}"),
            "src/w.rs",
            20 + idx,
            1,
        ));
    }
    lines.push(msg_json(
        "error",
        Some("E0432"),
        "unresolved import `missing_mod`",
        "src/lib.rs",
        1,
        5,
    ));

    let out = compress_cargo_json(&lines.join("\n"), 12);
    assert!(out.has_errors);
    assert_eq!(out.suppressed_warnings, 20);
    assert!(!out.rendered.contains("[warning"));
    let pos_e0432 = out.rendered.find("[error E0432]").unwrap();
    let pos_e0308 = out.rendered.find("[error E0308]").unwrap();
    assert!(pos_e0432 < pos_e0308);
    assert!(out.rendered.contains("(x15)"));
}

#[test]
fn compressor_e0502_e0277_and_fifty_warnings_respect_max_issues() {
    let e0502 = serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "level": "error",
            "code": { "code": "E0502" },
            "message": "cannot borrow `x` as mutable",
            "spans": [
                { "file_name": "src\\lib.rs", "line_start": 12, "column_start": 9, "is_primary": true, "label": "mutable borrow occurs here" },
                { "file_name": "src\\lib.rs", "line_start": 10, "column_start": 5, "is_primary": false, "label": "immutable borrow occurs here" }
            ],
            "children": [{
                "spans": [{ "suggested_replacement": "drop(r);" }]
            }]
        }
    })
    .to_string();
    let out_502 = compress_cargo_json(&e0502, 12);
    assert!(out_502.rendered.contains("[error E0502] src/lib.rs:12:9:"));
    assert!(
        out_502
            .rendered
            .contains("  @ L10: immutable borrow occurs here")
    );
    assert!(out_502.rendered.contains("  fix: drop(r);"));

    let e0277 = msg_json(
        "error",
        Some("E0277"),
        "trait bound not satisfied",
        "src/a.rs",
        3,
        2,
    );
    let out_277 = compress_cargo_json(&e0277, 12);
    assert!(out_277.has_e0277);
    assert!(out_277.rendered.ends_with("(raw: .archgate/last_fail.log)"));

    let fifty: Vec<String> = (1..=50)
        .map(|i| {
            msg_json(
                "warning",
                Some("dead_code"),
                &format!("unused item {i}"),
                "src/w.rs",
                i,
                1,
            )
        })
        .collect();
    let capped = compress_cargo_json(&fifty.join("\n"), 12);
    assert_eq!(capped.total_entries, 50);
    assert_eq!(capped.shown_entries, 12);
    assert!(
        capped
            .rendered
            .contains("... +38 more (raw: .archgate/last_fail.log)")
    );
}

#[test]
fn compressor_test_slicer_clips_assertions_and_internal_panicking_frames() {
    let long_a = "A".repeat(1000);
    let long_b = "B".repeat(1000);
    let raw = format!(
        "test ok_one ... ok\n\
         ---- mod_a::t_fail stdout ----\n\
         thread 'mod_a::t_fail' panicked at src\\lib.rs:42:5:\n\
         assertion `left == right` failed\n\
           left: {long_a}\n\
          right: {long_b}\n\
         stack backtrace:\n\
            0: std::panicking::begin_panic\n\
            1: core::panicking::assert_failed\n\
               at /rustc/hash/library/core/src/panicking.rs:100:5\n\
            2: crate::mod_a::step_one\n\
            3: crate::mod_a::step_two\n\
            4: crate::mod_a::step_three\n\
            5: crate::mod_a::step_four\n\
            6: std::rt::lang_start_internal\n\
         \n\
         failures:\n\
             mod_a::t_fail\n"
    );

    let sliced = slice_test_output(&raw, 15, 200);
    assert_eq!(sliced.failure_count, 1);
    assert!(
        sliced
            .rendered
            .contains("FAIL mod_a::t_fail (src/lib.rs:42)")
    );
    assert!(!sliced.rendered.contains("ok_one"));
    assert!(!sliced.rendered.contains("std::panicking"));
    assert!(!sliced.rendered.contains("step_four"));
    assert!(sliced.rendered.contains("step_three"));
    assert!(!sliced.rendered.contains(&"A".repeat(250)));
    assert!(sliced.rendered.contains(&format!("{}...", "A".repeat(200))));
    assert!(sliced.failures[0].lines.len() <= 15);
    assert!(sliced.rendered.ends_with("(raw: .archgate/last_fail.log)"));
}

#[test]
fn compressor_verify_issues_verified_receipt_matching_tree_sha() {
    let tmp = make_temp_crate(
        "verify_receipt_demo",
        &[
            (
                "src/lib.rs",
                "/// Adds one.\n/// ```\n/// assert_eq!(verify_receipt_demo::add_one(2), 3);\n/// ```\npub fn add_one(x: i32) -> i32 {\n    x + 1\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds_correctly() {\n        assert_eq!(super::add_one(4), 5);\n    }\n}\n",
            ),
            ("templates/hooks.json", "{}\n"),
        ],
    );
    let gen_lock = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(
        gen_lock.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&gen_lock.stderr)
    );

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_verify_checks(
        &paths,
        &VerifyOptions {
            git_mode: GitMode::Off,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0, "verify output: {}", res.output);
    assert_eq!(res.output, "OK\n");

    let expected_sha = paths
        .compute_tree_sha256(&["templates/**".to_owned()])
        .unwrap();
    let raw_receipt = std::fs::read_to_string(&paths.verified_receipt).unwrap();
    let receipt: VerifiedReceipt = serde_json::from_str(&raw_receipt).unwrap();
    assert_eq!(receipt.tree_sha256, expected_sha);
}

#[test]
fn compressor_mutants_exceptions_timeouts_and_silent_skip_detection() {
    let tmp = make_temp_crate(
        "mutants_demo",
        &[("src/lib.rs", "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n")],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();

    let raw_outcomes = r#"{
      "outcomes": [
        { "scenario": { "Mutant": { "package": "mutants_demo", "file": "src/lib.rs", "function": { "function_name": "calc" }, "span": { "start": { "line": 2, "column": 5 } }, "replacement": "0" } }, "summary": "MissedMutant" },
        { "scenario": { "Mutant": { "package": "mutants_demo", "file": "src/lib.rs", "function": { "function_name": "calc" }, "span": { "start": { "line": 2, "column": 5 } }, "replacement": "1" } }, "summary": "CaughtMutant" }
      ]
    }"#;
    let outcomes = parse_mutants_outcomes_json(raw_outcomes).unwrap();
    let fail_rep = evaluate_mutant_outcomes(&outcomes, &[], "", &graph, StrictVerifyMode::Lenient);
    assert_eq!(fail_rep.exit_code, 2);
    assert!(fail_rep.output.contains("[MUT-001]"));

    let exc_toml = r#"[[exceptions]]
file = "src/lib.rs"
function = "calc"
replacement = "0"
reason = "equivalent fallback"
"#;
    let exceptions: Vec<MutantException> = parse_mutant_exceptions(exc_toml).unwrap();
    let pass_rep = evaluate_mutant_outcomes(
        &outcomes,
        &exceptions,
        "",
        &graph,
        StrictVerifyMode::Lenient,
    );
    assert_eq!(pass_rep.exit_code, 0);

    let timeout_only = vec![MutantOutcome {
        file: "src/lib.rs".to_owned(),
        function: "calc".to_owned(),
        replacement: "Default::default()".to_owned(),
        line: 2,
        status: MutantStatus::Timeout,
        package: None,
    }];
    let to_rep =
        evaluate_mutant_outcomes(&timeout_only, &[], "", &graph, StrictVerifyMode::Lenient);
    assert_eq!(to_rep.exit_code, 2);
    assert!(to_rep.output.contains("[MUT-002]"));

    let comment_diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n pub fn calc(x: i32) -> i32 {\n+    // harmless comment\n     x + 1\n";
    let comment_rep =
        evaluate_mutant_outcomes(&[], &[], comment_diff, &graph, StrictVerifyMode::Strict);
    assert!(!comment_rep.silent_skip_warning);
    assert_eq!(comment_rep.exit_code, 0);

    let code_diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn calc(x: i32) -> i32 {\n-    x + 1\n+    x + 2\n }\n";
    let silent_lenient =
        evaluate_mutant_outcomes(&[], &[], code_diff, &graph, StrictVerifyMode::Lenient);
    assert!(silent_lenient.silent_skip_warning);
    assert_eq!(silent_lenient.exit_code, 0);
    let silent_strict =
        evaluate_mutant_outcomes(&[], &[], code_diff, &graph, StrictVerifyMode::Strict);
    assert_eq!(silent_strict.exit_code, 2);
}

#[test]
fn compressor_ast_grep_json_formats_and_truncates() {
    let raw_json = serde_json::json!([
        {
            "ruleId": "rust-no-allow-attr",
            "file": ".\\src\\lib.rs",
            "range": { "start": { "line": 4 } },
            "message": "Silent #[allow(...)] is forbidden."
        },
        {
            "ruleId": "rust-no-cfg-test-macro-in-prod",
            "file": "src/main.rs",
            "range": { "start": { "line": 9 } },
            "message": "cfg!(test) forbidden."
        }
    ])
    .to_string();

    let rendered = compress_ast_grep_json(&raw_json, 1);
    assert_eq!(
        rendered,
        "AST rust-no-allow-attr src/lib.rs:5: Silent #[allow(...)] is forbidden.\n... +1 more (raw: .archgate/last_fail.log)"
    );
}

fn msg_json(
    level: &str,
    code: Option<&str>,
    text: &str,
    file: &str,
    line: usize,
    col: usize,
) -> String {
    serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "level": level,
            "code": code.map(|c| serde_json::json!({ "code": c })),
            "message": text,
            "spans": [{
                "file_name": file,
                "line_start": line,
                "column_start": col,
                "is_primary": true
            }],
            "children": []
        }
    })
    .to_string()
}
