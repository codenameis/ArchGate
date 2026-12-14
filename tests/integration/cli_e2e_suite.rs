use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

use crate::fixtures::{run_git, write_file};

fn run_bin(
    root: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_archgate"));
    cmd.arg("--root").arg(root).args(args);
    for &(key, val) in extra_env {
        cmd.env(key, val);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_data
        && let Some(mut child_stdin) = child.stdin.take()
    {
        child_stdin.write_all(input.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn init_configured_git_crate(pkg_name: &str) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let manifest = format!(
        "[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[[test]]\nname = \"integration\"\npath = \"tests/integration/main.rs\"\n"
    );
    write_file(tmp.path(), "Cargo.toml", &manifest);
    write_file(tmp.path(), "src/lib.rs", "pub mod core;\n");
    write_file(
        tmp.path(),
        "src/core.rs",
        "#[must_use]\npub const fn add_one(x: i32) -> i32 {\n    x + 1\n}\n",
    );
    write_file(tmp.path(), "templates/note.txt", "v1\n");
    write_file(
        tmp.path(),
        ".gitignore",
        "target/\n.archgate/\n.agents/.state/\n",
    );

    run_git(tmp.path(), &["init"]);
    let lock_out = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(tmp.path())
        .output();
    if !lock_out.is_ok_and(|o| o.status.success()) {
        let gen_out = Command::new("cargo")
            .args(["generate-lockfile"])
            .current_dir(tmp.path())
            .output()
            .unwrap();
        assert!(gen_out.status.success());
    }

    let init_res = run_bin(tmp.path(), &["init"], None, &[]);
    assert_eq!(init_res.status.code(), Some(0), "{}", stderr_str(&init_res));
    let check_res = run_bin(tmp.path(), &["init", "--check"], None, &[]);
    assert_eq!(
        check_res.status.code(),
        Some(0),
        "{}",
        stdout_str(&check_res)
    );

    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "initial commit"]);
    tmp
}

#[test]
fn cli_e2e_configured_git_hooks_allow_and_block() {
    let tmp = init_configured_git_crate("e2e_cfg_hooks");

    let ok_edit = run_bin(
        tmp.path(),
        &["hook", "pre-edit"],
        Some(
            r#"{"file_path":"src/core.rs","content":"pub const fn add_one(x: i32) -> i32 { x + 1 }\n"}"#,
        ),
        &[],
    );
    assert_eq!(ok_edit.status.code(), Some(0));
    assert_eq!(stdout_str(&ok_edit), "");
    assert_eq!(stderr_str(&ok_edit), "");

    let bad_clippy = run_bin(
        tmp.path(),
        &["hook", "pre-edit"],
        Some(r#"{"file_path":"clippy.toml","content":"tampered = true\n"}"#),
        &[],
    );
    assert_eq!(bad_clippy.status.code(), Some(2));
    let clippy_err = stderr_str(&bad_clippy);
    assert!(clippy_err.contains("[BLOCK:SCOPE-003]"));
    assert_eq!(clippy_err.lines().count(), 3);

    let bad_cargo = run_bin(
        tmp.path(),
        &["hook", "pre-edit"],
        Some(
            r#"{"file_path":"Cargo.toml","content":"[package]\nname=\"e2e_cfg_hooks\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[lints.rust]\nunsafe_code=\"allow\"\n"}"#,
        ),
        &[],
    );
    assert_eq!(bad_cargo.status.code(), Some(2));
    assert!(stderr_str(&bad_cargo).contains("[BLOCK:SCOPE-003]"));

    let ok_cmd = run_bin(tmp.path(), &["hook", "pre-cmd"], Some("git status"), &[]);
    assert_eq!(ok_cmd.status.code(), Some(0));
    assert_eq!(stdout_str(&ok_cmd), "");
    assert_eq!(stderr_str(&ok_cmd), "");

    for blocked_cmd in [
        "git commit -m \"wip\"",
        "env RUSTFLAGS=\"-A warnings\" cargo clippy",
    ] {
        let blocked = run_bin(tmp.path(), &["hook", "pre-cmd"], Some(blocked_cmd), &[]);
        assert_eq!(blocked.status.code(), Some(2));
        let err = stderr_str(&blocked);
        assert!(err.contains("[BLOCK:"));
        assert_eq!(err.lines().count(), 3);
    }
}

#[test]
fn cli_e2e_configured_git_post_audit_and_boundaries() {
    let tmp = init_configured_git_crate("e2e_cfg_post");

    let post_out = run_bin(
        tmp.path(),
        &["hook", "post-audit"],
        Some(r#"{"file_path":"src/core.rs"}"#),
        &[],
    );
    assert_eq!(post_out.status.code(), Some(0));
    assert_eq!(stdout_str(&post_out), "");
    assert_eq!(stderr_str(&post_out), "");

    let head_oid = run_git(tmp.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    let audit_log =
        std::fs::read_to_string(tmp.path().join(".agents/.state/audit_log.jsonl")).unwrap();
    assert_eq!(audit_log.lines().count(), 1);
    assert!(audit_log.contains(&head_oid));
    assert!(audit_log.contains("src/core.rs"));

    for flag in ["--diff", "--full"] {
        let b = run_bin(tmp.path(), &["boundary", flag], None, &[]);
        assert_eq!(b.status.code(), Some(0), "{}", stdout_str(&b));
        assert_eq!(stdout_str(&b), "OK\n");
    }
}

#[test]
fn cli_e2e_configured_git_fast_verify_stop_loop_and_audit() {
    let tmp = init_configured_git_crate("e2e_cfg_flow");

    let touched_clean = run_bin(tmp.path(), &["audit", "--touched-only"], None, &[]);
    assert_eq!(touched_clean.status.code(), Some(0));
    let touched_raw = stdout_str(&touched_clean);
    assert_eq!(touched_raw.lines().count(), 1);
    let touched_json: serde_json::Value = serde_json::from_str(touched_raw.trim()).unwrap();
    assert_eq!(touched_json["status"], "ok");
    assert_eq!(touched_json["touched"], 0);
    assert_eq!(touched_json["scip"], "skipped_no_changes");

    let fast_out = run_bin(tmp.path(), &["fast", "--workspace"], None, &[]);
    assert_eq!(fast_out.status.code(), Some(0), "{}", stdout_str(&fast_out));
    assert_eq!(stdout_str(&fast_out), "OK\n");

    let verify_out = run_bin(tmp.path(), &["verify", "--workspace"], None, &[]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "err={} out={}",
        stderr_str(&verify_out),
        stdout_str(&verify_out)
    );
    assert_eq!(stdout_str(&verify_out), "OK\n");
    assert!(tmp.path().join(".archgate/verified_receipt.json").is_file());

    let clean_stop = run_bin(tmp.path(), &["hook", "stop"], None, &[]);
    assert_eq!(
        clean_stop.status.code(),
        Some(0),
        "{}",
        stderr_str(&clean_stop)
    );
    assert_eq!(stdout_str(&clean_stop), "");
    assert_eq!(stderr_str(&clean_stop), "");

    write_file(tmp.path(), "templates/note.txt", "v2\n");
    for expected_retry in ["retry 1/3", "retry 2/3", "retry 3/3"] {
        let stop_fail = run_bin(tmp.path(), &["hook", "stop"], None, &[]);
        assert_eq!(stop_fail.status.code(), Some(2));
        let err = stderr_str(&stop_fail);
        assert!(err.contains("[BLOCK:UNVERIFIED_STATE]"), "{err}");
        assert!(err.contains(expected_retry), "{err}");
    }

    write_file(
        tmp.path(),
        ".agents/.state/ESCALATION.json",
        r#"{"failed_rule":"UNVERIFIED_STATE","reproduction_command":"archgate verify","observed":"stale","expected":"clean"}"#,
    );
    let esc_stop = run_bin(tmp.path(), &["hook", "stop"], None, &[]);
    assert_eq!(esc_stop.status.code(), Some(0));
    assert_eq!(stdout_str(&esc_stop), "");
    assert_eq!(stderr_str(&esc_stop), "[ESCALATED:UNVERIFIED_STATE]\n");

    let audit_full = run_bin(tmp.path(), &["audit", "--full-repo"], None, &[]);
    assert_eq!(
        audit_full.status.code(),
        Some(0),
        "{}",
        stdout_str(&audit_full)
    );
    let full_raw = stdout_str(&audit_full);
    assert_eq!(full_raw.lines().count(), 1);
    let full_json: serde_json::Value = serde_json::from_str(full_raw.trim()).unwrap();
    assert_eq!(full_json["status"], "ok");
}

#[test]
fn cli_e2e_zero_config_nogit_and_missing_explicit_config() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"e2e_zero_cfg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "src/lib.rs",
        "#[must_use]\npub const fn double(n: i32) -> i32 {\n    n * 2\n}\n",
    );

    for (git_flag, expected_git_mode) in [("off", "off"), ("auto", "nogit")] {
        let b = run_bin(
            tmp.path(),
            &["boundary", "--full", "--git", git_flag],
            None,
            &[],
        );
        assert_eq!(b.status.code(), Some(0), "{}", stdout_str(&b));
        assert_eq!(stdout_str(&b), "OK\n");

        let f = run_bin(
            tmp.path(),
            &["fast", "--workspace", "--git", git_flag],
            None,
            &[],
        );
        assert_eq!(f.status.code(), Some(0), "{}", stdout_str(&f));
        assert_eq!(stdout_str(&f), "OK\n");

        let v = run_bin(
            tmp.path(),
            &["verify", "--workspace", "--git", git_flag],
            None,
            &[],
        );
        assert_eq!(v.status.code(), Some(0), "{}", stdout_str(&v));
        assert_eq!(stdout_str(&v), "OK\n");

        let a = run_bin(
            tmp.path(),
            &["audit", "--full-repo", "--git", git_flag],
            None,
            &[],
        );
        assert_eq!(a.status.code(), Some(0), "{}", stdout_str(&a));
        let json: serde_json::Value = serde_json::from_str(stdout_str(&a).trim()).unwrap();
        assert_eq!(json["policy_mode"], "zero_config");
        assert_eq!(json["git_mode"], expected_git_mode);
    }

    let missing_cfg = run_bin(
        tmp.path(),
        &["--config", "nonexistent.toml", "boundary", "--full"],
        None,
        &[],
    );
    assert_eq!(missing_cfg.status.code(), Some(1));
    assert!(stderr_str(&missing_cfg).contains("nonexistent.toml"));
}

#[test]
fn cli_e2e_agent_env_blocks_privileged_flags() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"e2e_agent_lock\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(tmp.path(), "src/lib.rs", "pub const fn ok() -> i32 { 1 }\n");

    let env_agent = [("ARCHGATE_AGENT", "1")];
    for cmd_args in [
        vec!["boundary", "--unlock-config"],
        vec!["boundary", "--snapshot-update"],
        vec!["audit", "--write-baseline", "--unlock-config"],
        vec!["audit", "--unlock-config"],
        vec!["init", "--force"],
    ] {
        let out = run_bin(tmp.path(), &cmd_args, None, &env_agent);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected agent lock rejection for {cmd_args:?}, stdout={}",
            stdout_str(&out)
        );
        assert_ne!(stderr_str(&out).trim(), "");
    }
}

#[test]
fn cli_e2e_full_scan_boundary_and_stop() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"e2e_full_boundary\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(tmp.path(), "src/lib.rs", "pub const fn ok() -> i32 { 1 }\n");
    write_file(
        tmp.path(),
        "src/orphan.rs",
        "pub const fn unreachable_orphan() -> i32 { 9 }\n",
    );
    write_file(
        tmp.path(),
        ".gitignore",
        "target/\n.archgate/\n.agents/.state/\n",
    );
    run_git(tmp.path(), &["init"]);
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "initial commit"]);

    let env_off = [("ARCHGATE_FULL_SCAN", "0")];
    let env_full = [("ARCHGATE_FULL_SCAN", "1")];

    let b_off = run_bin(tmp.path(), &["boundary"], None, &env_off);
    assert_eq!(b_off.status.code(), Some(0), "{}", stdout_str(&b_off));
    assert_eq!(stdout_str(&b_off), "OK\n");

    let b_full = run_bin(tmp.path(), &["boundary"], None, &env_full);
    assert_eq!(b_full.status.code(), Some(1), "{}", stdout_str(&b_full));
    assert!(stdout_str(&b_full).contains("ARCH-001"));

    let b_override = run_bin(tmp.path(), &["boundary", "--diff"], None, &env_full);
    assert_eq!(b_override.status.code(), Some(0));
    assert_eq!(stdout_str(&b_override), "OK\n");

    let stop_full = run_bin(tmp.path(), &["hook", "stop"], None, &env_full);
    assert_eq!(stop_full.status.code(), Some(2));
    assert!(stderr_str(&stop_full).contains("[BLOCK:ARCH-001]"));
}

#[test]
fn cli_e2e_full_scan_audit_and_override() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"e2e_full_audit\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "src/lib.rs",
        concat!(
            "#[cfg(feature = \"gpu\")] pub const fn gpu_a() -> i32 { 1 }\n",
            "#[cfg(feature = \"gpu\")] pub const fn gpu_b() -> i32 { 2 }\n",
            "#[cfg(feature = \"gpu\")] pub const fn gpu_c() -> i32 { 3 }\n",
            "#[cfg(feature = \"gpu\")] pub const fn gpu_d() -> i32 { 4 }\n",
            "pub const fn ok() -> i32 { 1 }\n",
        ),
    );
    write_file(
        tmp.path(),
        ".gitignore",
        "target/\n.archgate/\n.agents/.state/\n",
    );
    run_git(tmp.path(), &["init"]);
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "initial commit"]);

    let env_off = [("ARCHGATE_FULL_SCAN", "0")];
    let env_full = [("ARCHGATE_FULL_SCAN", "1")];

    let a_off = run_bin(tmp.path(), &["audit", "--scip", "off"], None, &env_off);
    assert_eq!(a_off.status.code(), Some(0));
    let a_off_json: serde_json::Value = serde_json::from_str(stdout_str(&a_off).trim()).unwrap();
    assert_eq!(a_off_json["touched"], 0);
    assert_eq!(a_off_json["scip"], "skipped_no_changes");

    let a_full = run_bin(tmp.path(), &["audit", "--scip", "off"], None, &env_full);
    assert_eq!(a_full.status.code(), Some(1), "{}", stdout_str(&a_full));
    let a_full_json: serde_json::Value = serde_json::from_str(stdout_str(&a_full).trim()).unwrap();
    assert_eq!(a_full_json["status"], "issues");
    assert!(a_full_json["touched"].is_null());
    assert_eq!(a_full_json["cohesion"][0]["rule_id"], "COH-004");

    let a_override = run_bin(
        tmp.path(),
        &["audit", "--touched-only", "--scip", "off"],
        None,
        &env_full,
    );
    assert_eq!(a_override.status.code(), Some(0));
    let a_override_json: serde_json::Value =
        serde_json::from_str(stdout_str(&a_override).trim()).unwrap();
    assert_eq!(a_override_json["touched"], 0);
    assert_eq!(a_override_json["scip"], "skipped_no_changes");
}
