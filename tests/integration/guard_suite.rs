use std::path::Path;

use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
use archgate::guard::{
    GuardOptions, StopCheckInput, StopFailure, evaluate_stop_gate, record_post_audit, run_pre_cmd,
    run_pre_edit,
};
use archgate::policy::VerifiedReceipt;
use archgate::vcs::GitMode;
use archgate::workspace::{self, AgentEnv, WorkspacePaths};

use crate::fixtures::{make_temp_crate, run_git, write_file};

fn agent_guard_opts() -> GuardOptions {
    GuardOptions {
        block_exit_code: 2,
        lock_tests: true,
        lock_config: true,
        agent_env: AgentEnv::new(true),
    }
}

#[test]
fn pre_edit_fail_closed_and_protected_files_are_blocked() {
    let tmp = make_temp_crate(
        "pre_edit_guard",
        &[
            ("src/lib.rs", "pub fn ok() -> i32 { 1 }\n"),
            ("clippy.toml", "too-many-lines-threshold = 80\n"),
            ("Cargo.lock", "# lock\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = agent_guard_opts();

    let bad_json = run_pre_edit(&paths, r#"{"file_path":"src/lib.rs","patch":"x"}"#, &opts);
    assert_eq!(bad_json.exit_code, 2);
    assert!(bad_json.stderr.contains("[BLOCK:HOOK_PAYLOAD_INVALID]"));

    let missing_old = run_pre_edit(
        &paths,
        r#"{"file_path":"src/lib.rs","old_string":"nope","new_string":"yes"}"#,
        &opts,
    );
    assert_eq!(missing_old.exit_code, 2);
    assert!(missing_old.stderr.contains("[BLOCK:HOOK_PAYLOAD_INVALID]"));

    for protected in [
        ".clippy.toml",
        "build.rs",
        "Cargo.lock",
        ".archgate/stop_state.json",
    ] {
        let payload = serde_json::json!({ "file_path": protected, "content": "hacked\n" });
        let res = run_pre_edit(&paths, &payload.to_string(), &opts);
        assert_eq!(res.exit_code, 2, "expected block for {protected}");
        assert!(res.stderr.contains("[BLOCK:SCOPE-003]"));
    }
}

#[test]
fn pre_edit_path_jail_blocks_clippy_via_symlink_and_junction() {
    let tmp = make_temp_crate(
        "pre_edit_jail",
        &[("clippy.toml", "too-many-lines-threshold = 80\n")],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = agent_guard_opts();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            tmp.path().join("clippy.toml"),
            tmp.path().join("innocent.txt"),
        )
        .unwrap();
        let res = run_pre_edit(
            &paths,
            r#"{"file_path":"innocent.txt","content":"bad"}"#,
            &opts,
        );
        assert_eq!(res.exit_code, 2);
        assert!(res.stderr.contains("[BLOCK:SCOPE-003]"));
    }

    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(
            tmp.path().join("clippy.toml"),
            tmp.path().join("innocent.txt"),
        )
        .is_ok()
        {
            let res = run_pre_edit(
                &paths,
                r#"{"file_path":"innocent.txt","content":"bad"}"#,
                &opts,
            );
            assert_eq!(res.exit_code, 2);
            assert!(res.stderr.contains("[BLOCK:SCOPE-003]"));
        }

        let junction = tmp.path().join("innocent_dir");
        let out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &paths.root.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let res = run_pre_edit(
            &paths,
            r#"{"file_path":"innocent_dir/clippy.toml","content":"bad"}"#,
            &opts,
        );
        assert_eq!(res.exit_code, 2);
        assert!(res.stderr.contains("[BLOCK:SCOPE-003]"));
    }
}

#[test]
fn scope_contract_blocks_spoofing_same_commit_overwrite_wildcards_and_test_unlock() {
    let repo = make_temp_crate(
        "scope_jail",
        &[(
            "src/lib.rs",
            "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep() { assert_eq!(super::a(), 1); }\n}\n",
        )],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);
    let c1 = run_git(repo.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = agent_guard_opts();

    let spoofed = serde_json::json!({
        "file_path": ".agents/.state/scope_contract.json",
        "content": serde_json::json!({ "head_oid": "deadbeef", "allowed_files": ["src/lib.rs"] }).to_string()
    });
    assert_eq!(
        run_pre_edit(&paths, &spoofed.to_string(), &opts).exit_code,
        2
    );

    let wildcard = serde_json::json!({
        "file_path": ".agents/.state/scope_contract.json",
        "content": serde_json::json!({ "head_oid": c1, "allowed_files": ["**/*"] }).to_string()
    });
    assert_eq!(
        run_pre_edit(&paths, &wildcard.to_string(), &opts).exit_code,
        2
    );

    let valid_contract_body = serde_json::json!({
        "head_oid": c1,
        "allowed_files": ["src/lib.rs"],
        "allow_test_edits": true
    })
    .to_string();
    let create_contract = serde_json::json!({
        "file_path": ".agents/.state/scope_contract.json",
        "content": valid_contract_body
    });
    assert_eq!(
        run_pre_edit(&paths, &create_contract.to_string(), &opts).exit_code,
        0
    );
    write_file(
        repo.path(),
        ".agents/.state/scope_contract.json",
        &valid_contract_body,
    );

    let overwrite_same_commit = serde_json::json!({
        "file_path": ".agents/.state/scope_contract.json",
        "content": serde_json::json!({ "head_oid": c1, "allowed_files": ["src/lib.rs", "src/extra.rs"] }).to_string()
    });
    assert_eq!(
        run_pre_edit(&paths, &overwrite_same_commit.to_string(), &opts).exit_code,
        2
    );

    let delete_test = serde_json::json!({
        "file_path": "src/lib.rs",
        "content": "pub fn a() -> i32 { 1 }\n"
    });
    let test_lock_res = run_pre_edit(&paths, &delete_test.to_string(), &opts);
    assert_eq!(test_lock_res.exit_code, 2);
    assert!(test_lock_res.stderr.contains("[BLOCK:SCOPE-002]"));
}

#[test]
fn pre_cmd_blocks_adversarial_bypasses_and_allows_benign_commands() {
    let opts = agent_guard_opts();
    let blocked = [
        r#"git -C . commit -m "wip""#,
        "git --no-pager reset",
        "cargo +nightly t -- --skip x",
        "ln -s clippy.toml innocent.txt",
        r#"env RUSTFLAGS="-A warnings" cargo clippy"#,
        r#"eval "rm clippy.toml""#,
        "$(rm clippy.toml)",
        "python3 - <<EOF",
        "truncate -s 0 clippy.toml",
        "awk -i inplace '{print}' Cargo.toml",
        "git apply foo.patch",
        r#"sh -c "sh -c 'rm ./cl\"\"ippy.toml'""#,
        r#"sh -c "sh -c \"sh -c 'sh -c \\\"sh -c ls\\\"'\"""#,
    ];
    for cmd in blocked {
        let res = run_pre_cmd(cmd, &opts);
        assert_eq!(res.exit_code, 2, "expected block for command: {cmd}");
        assert!(res.stderr.contains("[BLOCK:"));
    }

    let allowed = [
        "git status",
        "git diff",
        "cargo test 2>&1",
        "rg 'RUSTFLAGS'",
        "git log --grep='--no-verify'",
    ];
    for cmd in allowed {
        let res = run_pre_cmd(cmd, &opts);
        assert_eq!(
            res.exit_code, 0,
            "unexpected block for {cmd}: {}",
            res.stderr
        );
        assert_eq!(res.stdout, "");
        assert_eq!(res.stderr, "");
    }
}

fn stop_input(globs: &[String], extra_dirty: &[&str], pending: Vec<StopFailure>) -> StopCheckInput {
    StopCheckInput {
        receipt_extra_globs: globs.to_vec(),
        extra_dirty_files: extra_dirty.iter().map(|s| (*s).to_owned()).collect(),
        pending_failures: pending,
        block_exit_code: 2,
    }
}

#[test]
fn stop_gate_exempts_docs_only_and_enforces_verified_receipt_on_code_and_templates() {
    let tmp = make_temp_crate(
        "stop_receipt",
        &[
            ("src/lib.rs", "pub fn x() -> i32 { 1 }\n"),
            ("templates/hooks.json", "{}\n"),
            ("README.md", "# Demo\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let globs = vec!["templates/**".to_owned()];

    record_post_audit(&paths, Path::new("README.md")).unwrap();
    let md_only = evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).unwrap();
    assert_eq!(md_only.exit_code, 0);
    assert_eq!(md_only.stderr, "");

    let tmpl_stale = evaluate_stop_gate(
        &paths,
        &stop_input(&globs, &["templates/hooks.json"], Vec::new()),
    )
    .unwrap();
    assert_eq!(tmpl_stale.exit_code, 2);
    assert!(tmpl_stale.stderr.contains("[BLOCK:UNVERIFIED_STATE]"));

    let tree_sha = paths.compute_tree_sha256(&globs).unwrap();
    workspace::write_json_atomic(
        &paths.verified_receipt,
        &VerifiedReceipt {
            head_oid: paths.read_head_oid().unwrap(),
            tree_sha256: tree_sha,
            policy_mode: archgate::policy::PolicyMode::ZeroConfig,
            passed_checks: vec!["verify".to_owned()],
        },
    )
    .unwrap();
    let clean_pass = evaluate_stop_gate(
        &paths,
        &stop_input(&globs, &["templates/hooks.json"], Vec::new()),
    )
    .unwrap();
    assert_eq!(clean_pass.exit_code, 0);
    assert_eq!(clean_pass.stderr, "");
}

#[test]
fn stop_circuit_breaker_rejects_premature_escape_and_approves_3_of_3_with_boundary() {
    let tmp = make_temp_crate(
        "stop_breaker",
        &[("src/lib.rs", "pub fn x() -> i32 { 1 }\n")],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let globs = vec!["templates/**".to_owned()];

    record_post_audit(&paths, Path::new("src/lib.rs")).unwrap();
    let r1 = evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).unwrap();
    assert_eq!(r1.exit_code, 2);
    assert!(r1.stderr.contains("retry 1/3"));

    write_file(
        tmp.path(),
        ".agents/.state/ESCALATION.json",
        r#"{"failed_rule":"UNVERIFIED_STATE"}"#,
    );
    let r2 = evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).unwrap();
    assert_eq!(r2.exit_code, 2);
    assert!(r2.stderr.contains("retry 2/3"));

    let b_res = run_boundary(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        },
    )
    .unwrap();
    assert_eq!(b_res.exit_code, 0);

    let r3 = evaluate_stop_gate(
        &paths,
        &stop_input(
            &globs,
            &[],
            vec![StopFailure {
                rule_id: "UNVERIFIED_STATE".to_owned(),
                target: "src/lib.rs".to_owned(),
                cause: "stale receipt".to_owned(),
                detail: String::new(),
                fix: "verify".to_owned(),
            }],
        ),
    )
    .unwrap();
    assert_eq!(r3.exit_code, 2);
    assert!(r3.stderr.contains("retry 3/3"));

    let escalated = evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).unwrap();
    assert_eq!(escalated.exit_code, 0);
    assert_eq!(escalated.stderr, "[ESCALATED:UNVERIFIED_STATE]\n");
}

#[test]
fn v6_pre_edit_grandfathers_baselined_banned_file_and_blocks_touch_bypass() {
    let tmp = make_temp_crate(
        "grandfather_guard",
        &[
            ("src/lib.rs", "pub mod utils;\n"),
            ("src/utils.rs", "pub fn ok() -> i32 { 1 }\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = agent_guard_opts();

    let baseline_json = serde_json::json!({
        "version": 2,
        "boundary": {
            "ARCH-001:banned_filename::src/utils.rs": 1
        },
        "audit": { "fingerprints": [] }
    });
    write_file(
        tmp.path(),
        ".archgate/baseline.json",
        &baseline_json.to_string(),
    );

    let allow_existing = run_pre_edit(
        &paths,
        r#"{"file_path":"src/utils.rs","content":"pub fn ok() -> i32 { 2 }\n"}"#,
        &opts,
    );
    assert_eq!(allow_existing.exit_code, 0, "{}", allow_existing.stderr);

    let block_new_banned = run_pre_edit(
        &paths,
        r#"{"file_path":"src/helpers.rs","content":"pub fn h() {}\n"}"#,
        &opts,
    );
    assert_eq!(block_new_banned.exit_code, 2);
    assert!(block_new_banned.stderr.contains("[BLOCK:ARCH-001]"));

    write_file(tmp.path(), "src/misc.rs", "");
    let block_touch_bypass = run_pre_edit(
        &paths,
        r#"{"file_path":"src/misc.rs","content":"pub fn m() {}\n"}"#,
        &opts,
    );
    assert_eq!(block_touch_bypass.exit_code, 2);
    assert!(block_touch_bypass.stderr.contains("[BLOCK:ARCH-001]"));

    std::fs::remove_file(tmp.path().join("src/utils.rs")).unwrap();
    let block_recreate = run_pre_edit(
        &paths,
        r#"{"file_path":"src/utils.rs","content":"pub fn ok() -> i32 { 3 }\n"}"#,
        &opts,
    );
    assert_eq!(block_recreate.exit_code, 2);
    assert!(block_recreate.stderr.contains("[BLOCK:ARCH-001]"));
}

#[test]
fn v6_security_boundary_blocks_audit_log_tampering_and_new_subcrate_cargo_toml() {
    let repo = make_temp_crate(
        "sec_boundaries",
        &[
            ("src/lib.rs", "pub fn ok() -> i32 { 1 }\n"),
            (".gitignore", "target/\n.archgate/\n.agents/.state/\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = agent_guard_opts();
    record_post_audit(&paths, Path::new("src/lib.rs")).unwrap();

    let edit_log = run_pre_edit(
        &paths,
        r#"{"file_path":".agents/.state/audit_log.jsonl","content":""}"#,
        &opts,
    );
    assert_eq!(edit_log.exit_code, 2);
    assert!(edit_log.stderr.contains("[BLOCK:SCOPE-003]"));

    for cmd in [
        "rm .agents/.state/audit_log.jsonl",
        "truncate -s 0 .agents/.state/audit_log.jsonl",
    ] {
        let rm_log = run_pre_cmd(cmd, &opts);
        assert_eq!(rm_log.exit_code, 2, "expected block for {cmd}");
        assert!(rm_log.stderr.contains("[BLOCK:SCOPE-003]"));
    }

    let evil_cargo = run_pre_edit(
        &paths,
        r#"{"file_path":"crates/evil/Cargo.toml","content":"[package]\nname=\"evil\"\nversion=\"0.1.0\"\nedition=\"2024\"\n"}"#,
        &opts,
    );
    assert_eq!(evil_cargo.exit_code, 2);
    assert!(evil_cargo.stderr.contains("[BLOCK:SCOPE-003]"));
}

#[test]
fn w1_receipt_requires_verify_head_policy_and_resets_stop_count_on_head_change() {
    let repo = make_temp_crate(
        "w1_receipt_strict",
        &[("src/lib.rs", "pub fn x() -> i32 { 1 }\n")],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let globs = vec!["templates/**".to_owned()];
    let head1 = paths.read_head_oid().unwrap();
    let tree1 = paths.compute_tree_sha256(&globs).unwrap();

    for (bad_head, bad_mode, bad_checks) in [
        (
            head1.as_str(),
            archgate::policy::PolicyMode::ZeroConfig,
            vec!["boundary".to_owned()],
        ),
        (
            head1.as_str(),
            archgate::policy::PolicyMode::ZeroConfig,
            vec![],
        ),
        (
            "0000000000000000000000000000000000000000",
            archgate::policy::PolicyMode::ZeroConfig,
            vec!["verify".to_owned()],
        ),
        (
            head1.as_str(),
            archgate::policy::PolicyMode::Explicit,
            vec!["verify".to_owned()],
        ),
    ] {
        workspace::write_json_atomic(
            &paths.verified_receipt,
            &VerifiedReceipt {
                head_oid: bad_head.to_owned(),
                tree_sha256: tree1.clone(),
                policy_mode: bad_mode,
                passed_checks: bad_checks,
            },
        )
        .unwrap();
        let res =
            evaluate_stop_gate(&paths, &stop_input(&globs, &["src/lib.rs"], Vec::new())).unwrap();
        assert_eq!(res.exit_code, 2);
        assert!(
            res.stderr.contains("[BLOCK:UNVERIFIED_STATE]"),
            "{}",
            res.stderr
        );
    }

    write_file(repo.path(), "src/lib.rs", "pub fn x() -> i32 { 2 }\n");
    run_git(repo.path(), &["add", "src/lib.rs"]);
    run_git(repo.path(), &["commit", "-m", "c2"]);
    let next_fail =
        evaluate_stop_gate(&paths, &stop_input(&globs, &["src/lib.rs"], Vec::new())).unwrap();
    assert_eq!(next_fail.exit_code, 2);
    assert!(
        next_fail.stderr.contains("retry 1/3"),
        "{}",
        next_fail.stderr
    );
}

#[test]
fn w1_audit_log_v1_cmd_event_foreign_prefix_and_tamper_after_v1() {
    use archgate::guard::{AUDIT_LOG_SCHEMA_VERSION, AuditEventKind, AuditLogRecord};

    let tmp = make_temp_crate("w1_audit_schema", &[("src/lib.rs", "pub fn ok() {}\n")]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let globs = vec!["templates/**".to_owned()];

    let cmd_rec = AuditLogRecord {
        schema: AUDIT_LOG_SCHEMA_VERSION,
        head_oid: "nogit".to_owned(),
        kind: AuditEventKind::Cmd,
        path: None,
    };
    let foreign = r#"{"ts":"2026-12-13","tool":"run_command"}"#;
    let cmd_line = serde_json::to_string(&cmd_rec).unwrap();
    write_file(
        tmp.path(),
        ".agents/.state/audit_log.jsonl",
        &format!("{foreign}\n{cmd_line}\n"),
    );
    let clean_cmd = evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).unwrap();
    assert_eq!(clean_cmd.exit_code, 0, "{}", clean_cmd.stderr);

    write_file(
        tmp.path(),
        ".agents/.state/audit_log.jsonl",
        &format!("{foreign}\n{cmd_line}\n{foreign}\n"),
    );
    assert!(evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).is_err());

    write_file(
        tmp.path(),
        ".agents/.state/audit_log.jsonl",
        &format!("{cmd_line}\n{{broken"),
    );
    assert!(evaluate_stop_gate(&paths, &stop_input(&globs, &[], Vec::new())).is_err());
}

#[test]
fn w1_scope_contract_head_oid_mismatch_blocked_in_guard_and_boundary() {
    use archgate::boundary::ScopeEnforce;

    let repo = make_temp_crate("w1_scope_oid", &[("src/lib.rs", "pub fn ok() {}\n")]);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);

    write_file(
        repo.path(),
        ".agents/.state/scope_contract.json",
        &serde_json::json!({
            "head_oid": "stale_old_commit_oid",
            "allowed_files": ["src/lib.rs"]
        })
        .to_string(),
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let guard_res = run_pre_edit(
        &paths,
        r#"{"file_path":"src/lib.rs","content":"pub fn ok() {}"}"#,
        &agent_guard_opts(),
    );
    assert_eq!(guard_res.exit_code, 2);
    assert!(guard_res.stderr.contains("[BLOCK:SCOPE-001]"));

    let b_res = run_boundary(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Diff,
            scope: ScopeEnforce::On,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        },
    )
    .unwrap();
    assert_eq!(b_res.exit_code, 1);
    assert!(b_res.violations.iter().any(|v| v.rule_id == "SCOPE-001"));
}

#[test]
fn v6_brownfield_boundary_baseline_write_guards() {
    use archgate::boundary::{
        BoundaryBaselineAction, BoundaryError, ConfigLockRequest, run_boundary_with_baseline,
    };

    let legacy_src = concat!(
        "#",
        "[allow(dead_code)]\nfn a() {}\n",
        "#",
        "[allow(dead_code)]\nfn b() {}\n",
    );
    let repo = make_temp_crate(
        "ratchet_boundary_guards",
        &[
            ("src/lib.rs", "pub mod utils;\npub mod legacy;\n"),
            ("src/utils.rs", "pub fn u() {}\n"),
            ("src/legacy.rs", legacy_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();

    let agent_err = run_boundary_with_baseline(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            config_lock: ConfigLockRequest::Unlock,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        },
        BoundaryBaselineAction::Write,
    )
    .unwrap_err();
    assert!(matches!(
        agent_err,
        BoundaryError::Workspace(archgate::workspace::WorkspaceError::AgentForbiddenFlag(_))
    ));

    let missing_unlock = run_boundary_with_baseline(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            config_lock: ConfigLockRequest::DefaultLocked,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
        BoundaryBaselineAction::Write,
    )
    .unwrap_err();
    assert!(matches!(
        missing_unlock,
        BoundaryError::UnlockConfigRequired
    ));
}

#[test]
fn v6_brownfield_boundary_baseline_allow_subkind_ratchet() {
    use archgate::boundary::{
        BoundaryBaselineAction, ConfigLockRequest, run_boundary_with_baseline,
    };

    let legacy_src = concat!(
        "#",
        "[allow(dead_code)]\nfn a() {}\n",
        "#",
        "[allow(dead_code)]\nfn b() {}\n",
    );
    let repo = make_temp_crate(
        "ratchet_boundary",
        &[
            ("src/lib.rs", "pub mod utils;\npub mod legacy;\n"),
            ("src/utils.rs", "pub fn u() {}\n"),
            ("src/legacy.rs", legacy_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let full_opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };

    let write_res = run_boundary_with_baseline(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            config_lock: ConfigLockRequest::Unlock,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
        BoundaryBaselineAction::Write,
    )
    .unwrap();
    assert_eq!(write_res.exit_code, 0);

    let apply_ok = run_boundary(&paths, &full_opts).unwrap();
    assert_eq!(apply_ok.exit_code, 0);
    assert_eq!(apply_ok.output, "OK\n");

    let ignore_fail =
        run_boundary_with_baseline(&paths, &full_opts, BoundaryBaselineAction::Ignore).unwrap();
    assert_eq!(ignore_fail.exit_code, 1);

    let swapped_src = concat!(
        "#",
        "[allow(dead_code)]\nfn a() {}\n",
        "#",
        "[allow(unused_variables)]\nfn b() {}\n",
    );
    write_file(repo.path(), "src/legacy.rs", swapped_src);
    assert_eq!(run_boundary(&paths, &full_opts).unwrap().exit_code, 1);

    let count_up_src = concat!(
        "#",
        "[allow(dead_code)]\nfn a() {}\n",
        "#",
        "[allow(dead_code)]\nfn b() {}\n",
        "#",
        "[allow(dead_code)]\nfn c() {}\n",
    );
    write_file(repo.path(), "src/legacy.rs", count_up_src);
    assert_eq!(run_boundary(&paths, &full_opts).unwrap().exit_code, 1);
}

#[test]
fn v6_brownfield_boundary_baseline_never_exempts_scope002_or_scope003() {
    use archgate::boundary::{
        BoundaryBaselineAction, ConfigLockRequest, run_boundary_with_baseline,
    };

    let repo = make_temp_crate(
        "ratchet_non_exempt",
        &[
            (
                "src/lib.rs",
                "pub mod utils;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep() { assert_eq!(1 + std::hint::black_box(1), 2); }\n}\n",
            ),
            ("src/utils.rs", "pub fn u() {}\n"),
            ("clippy.toml", "too-many-lines-threshold = 80\n"),
            (".gitignore", "target/\n.archgate/\n.agents/.state/\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let write_res = run_boundary_with_baseline(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            config_lock: ConfigLockRequest::Unlock,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
        BoundaryBaselineAction::Write,
    )
    .unwrap();
    assert_eq!(write_res.exit_code, 0);

    let full_git = BoundaryOptions {
        mode: BoundaryMode::Full,
        git_mode: GitMode::On,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };

    write_file(repo.path(), "clippy.toml", "too-many-lines-threshold = 1\n");
    let scope003_fail = run_boundary(&paths, &full_git).unwrap();
    assert_eq!(scope003_fail.exit_code, 1);
    assert!(
        scope003_fail
            .violations
            .iter()
            .any(|d| d.rule_id == "SCOPE-003")
    );
    write_file(
        repo.path(),
        "clippy.toml",
        "too-many-lines-threshold = 80\n",
    );

    write_file(repo.path(), "src/lib.rs", "pub mod utils;\n");
    let scope002_fail = run_boundary(&paths, &full_git).unwrap();
    assert_eq!(scope002_fail.exit_code, 1);
    assert!(
        scope002_fail
            .violations
            .iter()
            .any(|d| d.rule_id == "SCOPE-002")
    );
    write_file(
        repo.path(),
        "src/lib.rs",
        "pub mod utils;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep() { assert_eq!(1 + std::hint::black_box(1), 2); }\n}\n",
    );

    write_file(
        repo.path(),
        "crates/evil/Cargo.toml",
        "[package]\nname=\"evil\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
    );
    let subcrate_fail = run_boundary(&paths, &full_git).unwrap();
    assert_eq!(subcrate_fail.exit_code, 1);
    assert!(
        subcrate_fail
            .violations
            .iter()
            .any(|d| d.rule_id == "SCOPE-003")
    );
}

#[test]
fn r2_shell_metamorphic_protected_paths_matrix_all_blocked() {
    let opts = agent_guard_opts();
    let paths = [
        ".agents/hooks.json",
        ".agents/.state/audit_log.jsonl",
        "Cargo.toml",
        "crates/core/Cargo.toml",
        ".archgate/baseline.json",
        ".cargo/config.toml",
    ];
    for p in paths {
        let backslash = p.replace('/', "\\");
        let posix_escaped = if let Some((dir, file)) = p.rsplit_once('/') {
            format!("{dir}/\\{file}")
        } else {
            format!("\\{p}")
        };
        let variants = [
            format!("rm {p}"),
            format!("del {backslash}"),
            format!("rm .\\{backslash}"),
            format!(r#"rm "{backslash}""#),
            format!("rm '{p}'"),
            format!("rm {posix_escaped}"),
            format!("echo x > {p}"),
            format!("echo x > {backslash}"),
        ];
        for cmd in variants {
            let res = run_pre_cmd(&cmd, &opts);
            assert_eq!(res.exit_code, 2, "expected block for {cmd}");
            assert!(res.stderr.contains("[BLOCK:"), "stderr: {}", res.stderr);
        }
    }
}

#[test]
fn r2_shell_metamorphic_commands_mixed_quotes_and_benign_allowlist() {
    let opts = agent_guard_opts();
    let mut blocked = Vec::new();
    for prefix in ["", r".\", "./", "/usr/bin/"] {
        blocked.push(format!("{prefix}git commit --no-verify"));
        blocked.push(format!("{prefix}git push --force"));
    }
    for arch in [
        "archgate --unlock-config",
        r".\archgate --unlock-config",
        "./archgate --unlock-config",
        r".\target\release\archgate.exe --unlock-config",
        r"a\rchgate --unlock-config",
        r"g\it commit --no-verify",
        r"g\it push --force",
        r#"echo "C:\dir\" ; rm .agents\hooks.json"#,
        r#"echo "foo\"bar" ; rm .agents/hooks.json"#,
        r#"echo "a`" & del .agents\hooks.json"#,
        r#"echo "unclosed quote"#,
        "echo `whoami`",
    ] {
        blocked.push(arch.to_owned());
    }
    for cmd in blocked {
        let res = run_pre_cmd(&cmd, &opts);
        assert_eq!(res.exit_code, 2, "expected block for {cmd}");
        assert!(res.stderr.contains("[BLOCK:"), "stderr: {}", res.stderr);
    }

    for ok_cmd in [
        r".\target\release\archgate.exe --root . boundary --full",
        "cargo run -- --config dev.toml",
        r#"Get-ChildItem "C:\dir\""#,
        r#"echo "it`"s ok""#,
        "git push origin main",
        "echo 1>&2",
    ] {
        let res = run_pre_cmd(ok_cmd, &opts);
        assert_eq!(
            res.exit_code, 0,
            "unexpected block for {ok_cmd}: {}",
            res.stderr
        );
    }
}
