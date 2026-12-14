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
            passed_checks: vec!["boundary".to_owned()],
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
