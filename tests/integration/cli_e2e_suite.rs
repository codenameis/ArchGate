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
    write_file(tmp.path(), ".agents/hooks.json", "{}\n");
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
            "pub const fn ok() -> i32 { 1 }\n",
            "#[cfg(feature = \"gpu\")] pub const fn gpu_c() -> i32 { 3 }\n",
            "#[cfg(feature = \"gpu\")] pub const fn gpu_d() -> i32 { 4 }\n",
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

#[test]
fn cli_e2e_v6_boundary_baseline_flags_and_audit_signals() {
    let tmp = init_configured_git_crate("e2e_v6_ratchet");
    write_file(tmp.path(), "src/lib.rs", "pub mod core;\npub mod utils;\n");
    write_file(tmp.path(), "src/utils.rs", "pub fn legacy() {}\n");
    run_git(tmp.path(), &["add", "src/lib.rs", "src/utils.rs"]);
    run_git(tmp.path(), &["commit", "-m", "add legacy utils"]);

    let agent_deny = run_bin(
        tmp.path(),
        &["boundary", "--write-baseline", "--unlock-config"],
        None,
        &[("ARCHGATE_AGENT", "1")],
    );
    assert_eq!(agent_deny.status.code(), Some(1));

    let write_ok = run_bin(
        tmp.path(),
        &["boundary", "--write-baseline", "--unlock-config"],
        None,
        &[],
    );
    assert_eq!(write_ok.status.code(), Some(0), "{}", stderr_str(&write_ok));
    assert_eq!(stdout_str(&write_ok), "OK\n");

    let apply_ok = run_bin(tmp.path(), &["boundary", "--full"], None, &[]);
    assert_eq!(apply_ok.status.code(), Some(0), "{}", stdout_str(&apply_ok));
    assert_eq!(stdout_str(&apply_ok), "OK\n");

    let ignore_fail = run_bin(
        tmp.path(),
        &["boundary", "--full", "--ignore-baseline"],
        None,
        &[],
    );
    assert_eq!(ignore_fail.status.code(), Some(1));
    assert!(stdout_str(&ignore_fail).contains("ARCH-001"));

    let audit_out = run_bin(
        tmp.path(),
        &["audit", "--full-repo", "--scip", "off"],
        None,
        &[],
    );
    assert_eq!(audit_out.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_str(stdout_str(&audit_out).trim()).unwrap();
    assert!(parsed["signals"].is_array());
}

#[test]
fn v6_dual_loc_file_bloat_tiers_and_exit_zero() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use std::fmt::Write as _;

    let mut clean_src = String::new();
    for i in 0..420 {
        writeln!(clean_src, "pub fn p_{i}() -> i32 {{ {i} }}").unwrap();
    }
    clean_src.push_str("#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok_many() {\n        let mut s = super::p_0();\n");
    for _ in 0..292 {
        clean_src.push_str("        s += 1;\n");
    }
    clean_src.push_str("        assert!(s > 0);\n    }\n}\n");

    let mut mid_src = String::new();
    for i in 0..620 {
        writeln!(mid_src, "pub fn a_{i}() -> i32 {{ {i} }}").unwrap();
    }
    let mut cap_src = String::new();
    for i in 0..820 {
        writeln!(cap_src, "pub fn c_{i}() -> i32 {{ {i} }}").unwrap();
    }
    let repo = make_temp_crate(
        "dual_loc_demo",
        &[
            (
                "src/lib.rs",
                "pub mod clean_with_tests;\npub mod mid_ok;\npub mod over_cap_big;\n",
            ),
            ("src/clean_with_tests.rs", &clean_src),
            ("src/mid_ok.rs", &mid_src),
            ("src/over_cap_big.rs", &cap_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let graph = archgate::graph::analyze_workspace(&paths).unwrap();
    assert_eq!(
        graph.files["src/clean_with_tests.rs"].summary.prod_lines,
        420
    );
    assert_eq!(
        graph.files["src/clean_with_tests.rs"].summary.total_lines,
        720
    );

    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 20,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    let bloat: Vec<_> = res
        .report
        .hygiene
        .iter()
        .filter(|h| h.kind == "file_bloat")
        .collect();
    assert_eq!(bloat.len(), 1);
    assert!(bloat.iter().all(|h| h.file != "src/clean_with_tests.rs"));
    assert!(bloat.iter().all(|h| h.file != "src/mid_ok.rs"));
    assert!(bloat.iter().any(|h| h.file == "src/over_cap_big.rs"
        && h.tier.as_deref() == Some("over_cap")
        && h.prod_lines == Some(820)));
}

#[test]
fn v6_signals_perf_loop_positives_closure_reset_and_non_loop_exclusions() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;

    let perf_src = r"
pub fn bad_and_safe(items: &mut Vec<i32>) {
    for _ in 0..2 {
        items.remove(0);
    }
    while items.len() > 1 {
        items.insert(0, 7);
    }
    loop {
        std::thread::sleep(std::time::Duration::from_millis(20));
        tokio::time::interval(std::time::Duration::from_micros(5_000));
        break;
    }
    for _ in 0..2 {
        let _cb = |x: &mut Vec<i32>| { x.remove(0); };
        fn nested(x: &mut Vec<i32>) { x.remove(0); }
        nested(items);
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        break;
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn ignored_in_tests() {
        let mut v = vec![1];
        for _ in 0..1 { v.remove(0); }
        assert!(v.is_empty());
    }
}
";
    let repo = make_temp_crate(
        "perf_signals_demo",
        &[
            ("src/lib.rs", "pub mod perf_cases;\n"),
            ("src/perf_cases.rs", perf_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    let sigs = res.report.signals.as_ref().unwrap();
    let details: Vec<&str> = sigs.iter().map(|s| s.detail.as_str()).collect();
    assert_eq!(
        details,
        vec![
            "remove(0)",
            "insert(0)",
            "sleep(from_millis)",
            "interval(from_micros)"
        ]
    );
    assert!(sigs.iter().all(|s| s.rule_id == "PERF-LOOP-001"));
}

#[test]
fn v6_signals_async_select_lhs_only_and_audit_baseline_ratchet() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditBaselineMode, AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let select_src = r"
pub async fn pump() {
    loop {
        tokio::select! {
            _ = reader.read_exact(&mut buf) => { writer.write_all(&buf).await; }
            _ = async { step1().await; step2().await; } => { writer.write_all(&buf).await; }
            _ = async { ok_single().await; } => writer.write_all(&buf).await,
        }
    }
    tokio::select! { _ = reader.read_exact(&mut buf) => {} }
}
";
    let repo = make_temp_crate(
        "select_signals_demo",
        &[
            ("src/lib.rs", "pub mod select_cases;\n"),
            ("src/select_cases.rs", select_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    let sigs = res.report.signals.as_ref().unwrap();
    assert_eq!(sigs.len(), 2);
    assert_eq!(sigs[0].rule_id, "ASYNC-SELECT-001");
    assert_eq!(sigs[0].detail, "read_exact");
    assert_eq!(sigs[1].rule_id, "ASYNC-SELECT-001");
    assert_eq!(sigs[1].detail, "multi_await_async_block");

    run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: true,
            agent_env: AgentEnv::new(false),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let ratcheted = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            baseline_mode: AuditBaselineMode::Diff,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ratcheted.report.signals.as_ref().unwrap().len(), 0);
    assert_eq!(ratcheted.report.ratchet.as_ref().unwrap().new_count, 0);
}

#[test]
fn v6_unified_baseline_merges_boundary_and_audit_atomically() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditBaselineMode, AuditOptions, AuditScopeMode, run_audit};
    use archgate::boundary::{
        BoundaryBaselineAction, BoundaryMode, BoundaryOptions, ConfigLockRequest,
        run_boundary_with_baseline,
    };
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let legacy_src = "#[cfg(feature = \"gpu\")] pub fn g1() {}\n#[cfg(feature = \"gpu\")] pub fn g2() {}\npub fn mid() {}\n#[cfg(feature = \"gpu\")] pub fn g3() {}\n#[cfg(feature = \"gpu\")] pub fn g4() {}\n";
    let repo = make_temp_crate(
        "unified_baseline_demo",
        &[
            ("src/lib.rs", "pub mod utils;\npub mod legacy;\n"),
            ("src/utils.rs", "pub fn u() {}\n"),
            ("src/legacy.rs", legacy_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let b_opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        config_lock: ConfigLockRequest::Unlock,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(false),
        ..BoundaryOptions::default()
    };
    assert_eq!(
        run_boundary_with_baseline(&paths, &b_opts, BoundaryBaselineAction::Write)
            .unwrap()
            .exit_code,
        0
    );

    run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: true,
            agent_env: AgentEnv::new(false),
            ..AuditOptions::default()
        },
    )
    .unwrap();

    let raw_after_audit = std::fs::read_to_string(&paths.baseline).unwrap();
    let doc1: serde_json::Value = serde_json::from_str(&raw_after_audit).unwrap();
    assert_eq!(
        doc1["boundary"]["ARCH-001:banned_filename::src/utils.rs"],
        1
    );
    assert_ne!(doc1["audit"]["fingerprints"].as_object().unwrap().len(), 0);

    run_boundary_with_baseline(&paths, &b_opts, BoundaryBaselineAction::Write).unwrap();
    let raw_after_reboundary = std::fs::read_to_string(&paths.baseline).unwrap();
    let doc2: serde_json::Value = serde_json::from_str(&raw_after_reboundary).unwrap();
    assert_eq!(doc2["audit"], doc1["audit"]);
}

#[test]
fn v6_antigravity_hook_envelope_and_json_decisions() {
    let tmp = init_configured_git_crate("e2e_agy_hooks");
    let root_s = tmp.path().to_string_lossy().into_owned();
    let agy = |ev: &str, name: &str, args: serde_json::Value| {
        serde_json::json!({ "hookEventName": ev, "cwd": root_s, "toolCall": { "name": name, "args": args } }).to_string()
    };
    let ok_e = run_bin(
        tmp.path(),
        &["hook", "pre-edit"],
        Some(&agy(
            "PreToolUse",
            "edit_file",
            serde_json::json!({"Path": "src/core.rs", "Target": "x + 1", "Replacement": "x + 2"}),
        )),
        &[],
    );
    assert_eq!((ok_e.status.code(), serde_json::from_str::<serde_json::Value>(stdout_str(&ok_e).trim()).unwrap()["decision"].as_str()), (Some(0), Some("allow")));
    let bad_e = run_bin(
        tmp.path(),
        &["hook", "pre-edit"],
        Some(&agy(
            "PreToolUse",
            "write_file",
            serde_json::json!({"Path": "clippy.toml", "Content": "x"}),
        )),
        &[],
    );
    assert_eq!((bad_e.status.code(), serde_json::from_str::<serde_json::Value>(stdout_str(&bad_e).trim()).unwrap()["decision"].as_str()), (Some(0), Some("deny")));
    let bad_c = run_bin(
        tmp.path(),
        &["hook", "pre-cmd"],
        Some(&agy(
            "PreToolUse",
            "run_command",
            serde_json::json!({"CommandLine": "git commit -m x"}),
        )),
        &[],
    );
    assert_eq!((bad_c.status.code(), serde_json::from_str::<serde_json::Value>(stdout_str(&bad_c).trim()).unwrap()["decision"].as_str()), (Some(0), Some("deny")));
    assert_eq!(
        run_bin(
            tmp.path(),
            &["hook", "post-audit"],
            Some(&agy(
                "PostToolUse",
                "edit_file",
                serde_json::json!({"Path": "src/core.rs"})
            )),
            &[]
        )
        .status
        .code(),
        Some(0)
    );
    let stop_b = run_bin(tmp.path(), &["hook", "stop"], Some(&serde_json::json!({"hookEventName": "Stop", "cwd": root_s, "terminationReason": "NO_TOOL_CALL"}).to_string()), &[]);
    assert_eq!((stop_b.status.code(), serde_json::from_str::<serde_json::Value>(stdout_str(&stop_b).trim()).unwrap()["decision"].as_str()), (Some(0), Some("continue")));
}

#[test]
fn v63_standalone_scan_zero_footprint_multicrate_full() {
    let repo = TempDir::new().unwrap();
    for (p, c) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\", \"crates/app\"]\n",
        ),
        (
            "crates/core/Cargo.toml",
            "[package]\nname = \"sc_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/core/src/lib.rs",
            "#[must_use]\npub const fn base_val() -> i32 { 7 }\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"sc_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsc_core = { path = \"../core\" }\n",
        ),
        (
            "crates/app/src/lib.rs",
            "#[must_use]\npub const fn app_val() -> i32 { sc_core::base_val() }\n",
        ),
    ] {
        write_file(repo.path(), p, c);
    }
    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let clean_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .args(["scan", &repo_arg, "--no-cache", "--format", "json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "{}",
        stderr_str(&clean_out)
    );
    let clean_json: serde_json::Value =
        serde_json::from_str(stdout_str(&clean_out).trim()).unwrap();
    assert_eq!(
        (
            clean_json["status"].as_str(),
            clean_json["scope"].as_str(),
            clean_json["boundary_errors"].as_u64()
        ),
        (Some("ok"), Some("full"), Some(0))
    );
    assert!(!repo.path().join(".archgate").exists() && !repo.path().join(".agents").exists());
}

#[test]
fn v63_standalone_scan_detects_violations_without_writes() {
    let repo = TempDir::new().unwrap();
    for (p, c) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\"]\n",
        ),
        (
            "crates/core/Cargo.toml",
            "[package]\nname = \"sc_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/core/src/lib.rs",
            "pub fn bad(v: &mut Vec<i32>) -> i32 {\n    for _ in 0..2 { let _ = v.remove(0); }\n    unsafe { 7 }\n}\n",
        ),
    ] {
        write_file(repo.path(), p, c);
    }
    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let scan = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_archgate"))
            .current_dir(outside.path())
            .args(["scan", &repo_arg, "--no-cache"])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let bad_out = scan(&["--format", "json"]);
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_json: serde_json::Value = serde_json::from_str(stdout_str(&bad_out).trim()).unwrap();
    assert!(
        bad_json["boundary"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule_id"].as_str() == Some("ARCH-UNSAFE-001"))
    );
    assert!(
        bad_json["audit"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["rule_id"].as_str() == Some("PERF-LOOP-001"))
    );
    let text = stdout_str(&scan(&[]));
    assert!(
        text.contains("[boundary]")
            && text.contains("ARCH-UNSAFE-001")
            && text.contains("PERF-LOOP-001")
    );
    assert!(!repo.path().join(".archgate").exists() && !repo.path().join(".agents").exists());
}

#[test]
fn v63_standalone_scan_external_config_and_baseline() {
    let repo = TempDir::new().unwrap();
    for (p, c) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\", \"crates/app\"]\n",
        ),
        (
            "crates/core/Cargo.toml",
            "[package]\nname = \"sc_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/core/src/lib.rs",
            "pub fn slow_clean(v: &mut Vec<i32>) -> i32 {\n    for _ in 0..2 { let _ = v.remove(0); }\n    unsafe { 7 }\n}\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"sc_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsc_core = { path = \"../core\" }\n",
        ),
        (
            "crates/app/src/lib.rs",
            "#[must_use]\npub const fn app_val() -> i32 { sc_core::base_val() }\n",
        ),
    ] {
        write_file(repo.path(), p, c);
    }
    let outside = TempDir::new().unwrap();
    write_file(
        outside.path(),
        "ext_boundaries.toml",
        "[[zones]]\nname = \"app\"\nprofile = \"application\"\ncrates = [\"sc_app\"]\nallow_depends_on = []\n\n[[zones]]\nname = \"core\"\nprofile = \"application\"\ncrates = [\"sc_core\"]\nallow_depends_on = []\n",
    );
    write_file(
        outside.path(),
        "ext_baseline.json",
        "{\n  \"version\": 2,\n  \"boundary\": {\"ARCH-UNSAFE-001:unsafe_usage:unsafe_block:slow_clean::crates/core/src/lib.rs\": 1},\n  \"audit\": {\"fingerprints\": {}}\n}\n",
    );
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let cfg_s = outside
        .path()
        .join("ext_boundaries.toml")
        .to_string_lossy()
        .into_owned();
    let base_s = outside
        .path()
        .join("ext_baseline.json")
        .to_string_lossy()
        .into_owned();
    let run_j = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
            .current_dir(outside.path())
            .args(["scan", &repo_arg, "--no-cache", "--format", "json"])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(stdout_str(&out).trim()).unwrap();
        (out.status.code(), val)
    };
    let (cfg_code, cfg_json) = run_j(&["--config", &cfg_s]);
    assert_eq!(cfg_code, Some(1));
    assert!(
        cfg_json["boundary"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["rule_id"].as_str() == Some("ARCH-001"))
    );
    let (base_code, base_json) = run_j(&["--baseline", &base_s]);
    assert_eq!(
        (base_code, base_json["boundary_errors"].as_u64()),
        (Some(0), Some(0))
    );
    assert!(
        base_json["audit"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["rule_id"].as_str() == Some("PERF-LOOP-001"))
    );
    assert!(!repo.path().join(".archgate").exists());
}

#[test]
fn v63_standalone_scan_diff_scope() {
    let repo = TempDir::new().unwrap();
    for (p, c) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\", \"crates/app\"]\n",
        ),
        (
            "crates/core/Cargo.toml",
            "[package]\nname = \"sc_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/core/src/lib.rs",
            "pub fn slow_clean(v: &mut Vec<i32>) -> i32 {\n    for _ in 0..2 { let _ = v.remove(0); }\n    unsafe { 7 }\n}\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"sc_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsc_core = { path = \"../core\" }\n",
        ),
        (
            "crates/app/src/lib.rs",
            "#[must_use]\npub const fn app_val() -> i32 { 1 }\n",
        ),
    ] {
        write_file(repo.path(), p, c);
    }
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["config", "user.email", "ci@example.com"]);
    run_git(repo.path(), &["config", "user.name", "CI"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "with_core_issue"]);
    write_file(
        repo.path(),
        "crates/app/src/lib.rs",
        "#[must_use]\npub const fn app_val() -> i32 { 11 }\n",
    );

    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let diff_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .args([
            "scan",
            &repo_arg,
            "--no-cache",
            "--diff",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let diff_json: serde_json::Value = serde_json::from_str(stdout_str(&diff_out).trim()).unwrap();
    assert_eq!(
        (
            diff_out.status.code(),
            diff_json["scope"].as_str(),
            diff_json["boundary_errors"].as_u64()
        ),
        (Some(0), Some("diff"), Some(0))
    );
    assert!(!repo.path().join(".archgate").exists());
}

#[test]
fn v65_standalone_scan_unsafe_stats_and_safe_diff_silent() {
    let repo = TempDir::new().unwrap();
    let ffi = concat!(
        "#![deny(unsafe_code)]\n\n// SAFETY: Called by JVM under C ABI.\n",
        "#[expect(unsafe_code, reason = \"JNI C ABI entrypoint\")]\n#[unsafe(no_mangle)]\n",
        "pub extern \"system\" fn jni_entry() -> i32 { 1 }\n\n",
    );
    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname=\"ffi_scan\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
    );
    write_file(
        repo.path(),
        "src/lib.rs",
        &format!("{ffi}#[must_use]\npub const fn safe_helper() -> i32 {{ 10 }}\n"),
    );
    for args in [
        &["init"][..],
        &["config", "user.email", "ci@example.com"],
        &["config", "user.name", "CI"],
        &["add", "."],
        &["commit", "-m", "init_ffi"],
    ] {
        run_git(repo.path(), args);
    }
    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let scan = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_archgate"))
            .current_dir(outside.path())
            .args(["scan", &repo_arg, "--no-cache"])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let full_txt = scan(&["--format", "text"]);
    assert_eq!(full_txt.status.code(), Some(0));
    let full_s = stdout_str(&full_txt);
    assert!(
        full_s.contains("boundary=0")
            && full_s.contains("signals=0")
            && full_s.contains("unsafe=1"),
        "{full_s}"
    );

    write_file(
        repo.path(),
        "src/lib.rs",
        &format!("{ffi}#[must_use]\npub const fn safe_helper() -> i32 {{ 20 }}\n"),
    );
    let diff_s = stdout_str(&scan(&["--diff", "--format", "text"]));
    assert!(
        diff_s.contains("signals=0") && diff_s.contains("unsafe=1"),
        "{diff_s}"
    );
    let diff_json: serde_json::Value =
        serde_json::from_str(stdout_str(&scan(&["--diff", "--format", "json"])).trim()).unwrap();
    let sig_n = diff_json["audit"]["signals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["rule_id"].as_str() == Some("SIG-UNSAFE-SURFACE-001"))
        .count();
    assert_eq!(
        (diff_json["audit"]["unsafe_count"].as_u64(), sig_n),
        (Some(1), 0)
    );
    assert!(!repo.path().join(".archgate").exists());
}

#[test]
fn v65_standalone_scan_diff_emits_signal_only_on_unsafe_edit() {
    let repo = TempDir::new().unwrap();
    let ffi = concat!(
        "#![deny(unsafe_code)]\n\n// SAFETY: Called by JVM under C ABI.\n",
        "#[expect(unsafe_code, reason = \"JNI C ABI entrypoint\")]\n#[unsafe(no_mangle)]\n",
        "pub extern \"system\" fn jni_entry() -> i32 { 1 }\n\n",
    );
    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname=\"ffi_scan\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
    );
    write_file(
        repo.path(),
        "src/lib.rs",
        &format!("{ffi}#[must_use]\npub const fn safe_helper() -> i32 {{ 10 }}\n"),
    );
    for args in [
        &["init"][..],
        &["config", "user.email", "ci@example.com"],
        &["config", "user.name", "CI"],
        &["add", "."],
        &["commit", "-m", "init_ffi"],
    ] {
        run_git(repo.path(), args);
    }
    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let scan_json = || {
        let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
            .current_dir(outside.path())
            .args([
                "scan",
                &repo_arg,
                "--no-cache",
                "--diff",
                "--format",
                "json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        serde_json::from_str::<serde_json::Value>(stdout_str(&out).trim()).unwrap()
    };
    let sig_n = |j: &serde_json::Value| {
        j["audit"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["rule_id"].as_str() == Some("SIG-UNSAFE-SURFACE-001"))
            .count()
    };

    write_file(
        repo.path(),
        "src/lib.rs",
        &format!(
            "{ffi}#[must_use]\npub const fn safe_helper() -> i32 {{ 10 }}\npub fn read_ptr(p: *const u8) -> u8 {{\n    // SAFETY: valid ptr\n    #[expect(unsafe_code, reason = \"read\")]\n    unsafe {{ *p }}\n}}\n"
        ),
    );
    let add_json = scan_json();
    assert_eq!(
        (add_json["audit"]["unsafe_count"].as_u64(), sig_n(&add_json)),
        (Some(2), 1)
    );

    let mod_ffi = concat!(
        "#![deny(unsafe_code)]\n\n// SAFETY: Called by JVM under C ABI.\n",
        "#[expect(unsafe_code, reason = \"JNI C ABI entrypoint\")]\n#[unsafe(no_mangle)]\n",
        "pub extern \"system\" fn jni_entry(v: i32) -> i32 { v }\n\n",
        "#[must_use]\npub const fn safe_helper() -> i32 { 10 }\n",
    );
    write_file(repo.path(), "src/lib.rs", mod_ffi);
    let mod_json = scan_json();
    assert_eq!(
        (mod_json["audit"]["unsafe_count"].as_u64(), sig_n(&mod_json)),
        (Some(1), 1)
    );
    assert!(!repo.path().join(".archgate").exists());
}

#[test]
fn v66_standalone_scan_no_cache_never_creates_archgate_artifacts() {
    let outside = TempDir::new().unwrap();
    let clean_repo = TempDir::new().unwrap();
    write_file(
        clean_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"clean_standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        clean_repo.path(),
        "src/lib.rs",
        "#[must_use]\npub const fn add_two(x: i32) -> i32 {\n    x + 2\n}\n",
    );
    let clean_arg = clean_repo.path().to_string_lossy().into_owned();
    let clean_scan = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .args(["scan", &clean_arg, "--no-cache", "--format", "text"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        clean_scan.status.code(),
        Some(0),
        "{}",
        stderr_str(&clean_scan)
    );
    assert!(stdout_str(&clean_scan).contains("status=ok"));
    assert!(
        !clean_repo.path().join(".archgate").exists()
            && !clean_repo.path().join(".agents").exists()
    );

    let bad_repo = TempDir::new().unwrap();
    write_file(
        bad_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"bad_standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        bad_repo.path(),
        "src/lib.rs",
        "pub fn bad(v: &mut Vec<i32>) -> i32 {\n    for _ in 0..2 { let _ = v.remove(0); }\n    unsafe { 7 }\n}\n",
    );
    write_file(
        bad_repo.path(),
        "src/orphan.rs",
        "pub fn unused_file() {}\n",
    );
    let bad_arg = bad_repo.path().to_string_lossy().into_owned();
    let bad_scan = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .args(["scan", &bad_arg, "--no-cache", "--format", "text"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_scan.status.code(), Some(1));
    let bad_txt = stdout_str(&bad_scan);
    assert!(
        bad_txt.contains("ARCH-001") && bad_txt.contains("ARCH-UNSAFE-001"),
        "{bad_txt}"
    );
    assert!(
        !bad_repo.path().join(".archgate").exists() && !bad_repo.path().join(".agents").exists()
    );
}

#[test]
fn v66_standalone_raw_hooks_noop_without_creating_artifacts() {
    let bad_repo = TempDir::new().unwrap();
    write_file(
        bad_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"raw_hook_standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        bad_repo.path(),
        "src/lib.rs",
        "pub fn bad() -> i32 {\n    unsafe { 7 }\n}\n",
    );
    write_file(
        bad_repo.path(),
        "src/orphan.rs",
        "pub fn unused_file() {}\n",
    );

    for (args, stdin_payload) in [
        (&["hook", "stop"][..], None),
        (
            &["hook", "post-audit"][..],
            Some(r#"{"file_path":"src/lib.rs"}"#),
        ),
        (
            &["hook", "pre-edit"][..],
            Some(r#"{"file_path":"clippy.toml","content":"tamper"}"#),
        ),
        (&["hook", "pre-cmd"][..], Some("git commit -m wip")),
        (&["hook", "session-start"][..], Some("")),
    ] {
        let out = run_bin(bad_repo.path(), args, stdin_payload, &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "raw hook {args:?} stderr={}",
            stderr_str(&out)
        );
        assert_eq!(stdout_str(&out), "");
        assert_eq!(stderr_str(&out), "");
    }
    assert!(
        !bad_repo.path().join(".archgate").exists() && !bad_repo.path().join(".agents").exists()
    );
}

#[test]
fn v66_standalone_antigravity_hooks_noop_across_cwd_without_creating_artifacts() {
    let bad_repo = TempDir::new().unwrap();
    write_file(
        bad_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"agy_hook_standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        bad_repo.path(),
        "src/lib.rs",
        "pub fn bad() -> i32 { unsafe { 7 } }\n",
    );
    let bad_s = bad_repo.path().to_string_lossy().into_owned();
    let initialized_other = TempDir::new().unwrap();
    write_file(
        initialized_other.path(),
        ".agents/hooks.json",
        "{\"hooks\":{}}\n",
    );
    let agy_cases = [
        ("stop", serde_json::json!({"hookEventName": "Stop", "cwd": bad_s, "terminationReason": "DONE"}).to_string(), "{}"),
        ("post-audit", serde_json::json!({"hookEventName": "PostToolUse", "cwd": bad_s, "toolCall": {"name": "edit_file", "args": {"Path": "src/lib.rs"}}}).to_string(), "{}"),
        ("pre-edit", serde_json::json!({"hookEventName": "PreToolUse", "cwd": bad_s, "toolCall": {"name": "write_file", "args": {"Path": "clippy.toml", "Content": "x"}}}).to_string(), "{\"decision\":\"allow\"}"),
        ("pre-cmd", serde_json::json!({"hookEventName": "PreToolUse", "cwd": bad_s, "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit -m x"}}}).to_string(), "{\"decision\":\"allow\"}"),
        ("session-start", serde_json::json!({"hookEventName": "SessionStart", "workspacePaths": [bad_s]}).to_string(), "{}"),
    ];
    for (subcmd, payload, expected_json) in agy_cases {
        let mut child = Command::new(env!("CARGO_BIN_EXE_archgate"))
            .current_dir(initialized_other.path())
            .args(["hook", subcmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(stdout_str(&out).trim(), expected_json);
        assert_eq!(stderr_str(&out), "");
    }
    assert!(
        !bad_repo.path().join(".archgate").exists() && !bad_repo.path().join(".agents").exists()
    );
    assert!(!initialized_other.path().join(".archgate").exists());
}

#[test]
fn v66_duplicate_mod_between_lib_and_bin_detected_without_false_positives() {
    let repo = TempDir::new().unwrap();
    for (p, c) in [
        (
            "Cargo.toml",
            "[package]\nname = \"dup_mod_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        ("src/lib.rs", "pub mod shared;\n"),
        (
            "src/shared.rs",
            "#[must_use]\npub const fn val() -> i32 {\n    42\n}\n",
        ),
        (
            "src/main.rs",
            "mod shared;\n\nfn main() {\n    let _ = shared::val();\n}\n",
        ),
        (
            "src/bin/clean_tool.rs",
            "fn main() {\n    let _ = dup_mod_demo::shared::val();\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn clean() {\n        assert_eq!(dup_mod_demo::shared::val(), 42);\n    }\n}\n",
        ),
    ] {
        write_file(repo.path(), p, c);
    }

    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let scan_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .args(["scan", &repo_arg, "--no-cache", "--format", "json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(scan_out.status.code(), Some(0), "{}", stderr_str(&scan_out));
    let parsed: serde_json::Value = serde_json::from_str(stdout_str(&scan_out).trim()).unwrap();
    let dup_hits: Vec<&serde_json::Value> = parsed["audit"]["hygiene"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["kind"].as_str() == Some("HYG-DUP-MOD-001"))
        .collect();
    assert_eq!(dup_hits.len(), 1, "{parsed}");
    assert_eq!(dup_hits[0]["file"].as_str(), Some("src/main.rs"));
    assert_eq!(dup_hits[0]["symbol"].as_str(), Some("shared"));
    assert!(
        dup_hits[0]["message"]
            .as_str()
            .unwrap()
            .contains("src/shared.rs")
    );
    assert!(!repo.path().join(".archgate").exists() && !repo.path().join(".agents").exists());
}

#[test]
fn v63_circuit_breaker_loc_800_prod_1100_total_and_mechanical_filenames() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::graph::rattle_rules::{
        RattleFileInput, check_file_rattle_rules, collect_workspace_facts,
    };
    use archgate::policy::{RattleGateConfig, is_banned_filename};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use std::fmt::Write as _;

    for banned in [
        "src/foo_part2.rs",
        "src/bar_aux.rs",
        "src/baz_ext.rs",
        "src/qux_ops.rs",
        "src/step_wave1.rs",
        "src/str_helpers.rs",
        "src/part3.rs",
        "src/wave_2.rs",
    ] {
        assert!(is_banned_filename(banned), "expected banned: {banned}");
        let cfg = RattleGateConfig::default();
        let file = RattleFileInput {
            rel_path: banned,
            crate_name: "demo",
            source: "pub fn ok() -> i32 { 1 }\n",
            is_dedicated_test: false,
            is_workspace_lib_or_mod: false,
        };
        let facts = collect_workspace_facts(std::slice::from_ref(&file), &cfg);
        let diags = check_file_rattle_rules(&file, &cfg, &facts, None);
        assert!(
            diags.iter().any(|d| d.rule_id == "RG-COH-001"),
            "expected RG-COH-001 on {banned}: {diags:?}"
        );
    }
    for clean in [
        "src/operator.rs",
        "src/extension.rs",
        "src/partition.rs",
        "src/waveform.rs",
        "src/write_partition.rs",
    ] {
        assert!(!is_banned_filename(clean), "unexpected ban: {clean}");
    }

    let make_loc_file = |prod: usize, test_stmts: usize| -> String {
        let mut s = String::new();
        for i in 0..prod {
            writeln!(s, "pub fn f_{i}() -> i32 {{ {i} }}").unwrap();
        }
        s.push_str("#[cfg(test)]\nmod tests {\n    #[test]\n    fn run() {\n        let mut a = super::f_0();\n");
        for _ in 0..test_stmts {
            s.push_str("        a += 1;\n");
        }
        s.push_str("        assert!(a > 0);\n    }\n}\n");
        s
    };
    let ok_src = make_loc_file(750, 292);
    let over_src = make_loc_file(750, 372);
    let repo = make_temp_crate(
        "loc_v63",
        &[
            ("src/lib.rs", "pub mod ok_big;\npub mod over_total;\n"),
            ("src/ok_big.rs", &ok_src),
            ("src/over_total.rs", &over_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 20,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    let bloat: Vec<&str> = res
        .report
        .hygiene
        .iter()
        .filter(|h| h.kind == "file_bloat")
        .map(|h| h.file.as_str())
        .collect();
    assert!(!bloat.contains(&"src/ok_big.rs"), "bloat={bloat:?}");
    assert!(bloat.contains(&"src/over_total.rs"), "bloat={bloat:?}");

    let cfg = RattleGateConfig::default();
    let ok_in = RattleFileInput {
        rel_path: "src/ok_big.rs",
        crate_name: "loc_v63",
        source: &ok_src,
        is_dedicated_test: false,
        is_workspace_lib_or_mod: false,
    };
    let over_in = RattleFileInput {
        rel_path: "src/over_total.rs",
        crate_name: "loc_v63",
        source: &over_src,
        is_dedicated_test: false,
        is_workspace_lib_or_mod: false,
    };
    let facts = collect_workspace_facts(&[ok_in.clone(), over_in.clone()], &cfg);
    assert!(
        !check_file_rattle_rules(&ok_in, &cfg, &facts, None)
            .iter()
            .any(|d| d.rule_id == "RG-COH-002")
    );
    assert!(
        check_file_rattle_rules(&over_in, &cfg, &facts, None)
            .iter()
            .any(|d| d.rule_id == "RG-COH-002")
    );
}

#[test]
fn v64_uninitialized_repo_never_creates_archgate_artifacts_on_any_readonly_subcmd() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"clean_zero_fp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    let ext_cfg_dir = TempDir::new().unwrap();
    write_file(
        ext_cfg_dir.path(),
        "boundaries.toml",
        "[[zones]]\nname = \"app\"\nprofile = \"application\"\ncrates = [\"clean_zero_fp\"]\n",
    );
    let ext_cfg_s = ext_cfg_dir
        .path()
        .join("boundaries.toml")
        .to_string_lossy()
        .into_owned();
    for args in [
        &["audit", "--full-repo", "--scip", "off", "--git", "off"][..],
        &["boundary", "--full", "--git", "off"][..],
        &["check", "--full", "--fast-ast-only"][..],
        &["vet", "--git", "off"][..],
        &["map", "--git", "off"][..],
        &[
            "--no-cache",
            "audit",
            "--full-repo",
            "--scip",
            "off",
            "--git",
            "off",
        ][..],
        &[
            "--config",
            ext_cfg_s.as_str(),
            "audit",
            "--full-repo",
            "--scip",
            "off",
            "--git",
            "off",
        ][..],
    ] {
        let out = run_bin(tmp.path(), args, None, &[]);
        assert!(
            out.status.code().is_some(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !tmp.path().join(".archgate").exists(),
            "args={args:?} leaked .archgate/"
        );
        assert!(
            !tmp.path().join(".rattle-gate").exists(),
            "args={args:?} leaked .rattle-gate/"
        );
    }
}

#[test]
fn v68_scan_diff_with_local_slm_runs_stage3a_and_stage3b_zero_footprint() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname = \"slm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(repo.path(), "src/lib.rs", "pub mod index;\n");
    write_file(
        repo.path(),
        "src/index.rs",
        "pub fn resolve_pkg(segs: &[&str], norm: &str) -> Option<&str> {\n    if norm.contains(\"/alpha/src/\") {\n        return segs.first().copied();\n    }\n    None\n}\n",
    );
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo.path())
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", stderr_str(&out));
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "t@example.com"]);
    git(&["config", "user.name", "t"]);
    git(&["add", "."]);
    git(&["commit", "-m", "base"]);

    write_file(
        repo.path(),
        "src/index.rs",
        "pub fn resolve_pkg(segs: &[&str], norm: &str) -> Option<&str> {\n    if norm.contains(\"/beta/src/\") {\n        return segs.iter().position(|s| *s == \"beta\").and_then(|i| segs.get(i + 1).copied());\n    }\n    None\n}\n",
    );
    write_file(repo.path(), "web/app.js", "export const x = 1;\n");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut saw_scout, mut saw_cross) = (false, false);
        for _ in 0..3 {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0_u8; 32768];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET /health") {
                r#"{"status":"ok"}"#.to_owned()
            } else if req.contains("CrossFileAuditResult") {
                saw_cross = true;
                assert!(req.contains("src/index.rs") && !req.contains("web/app.js"));
                let inner = serde_json::json!({
                    "summary": "unanchored segment match",
                    "findings": [
                        {"file": "src/ghost.rs", "line": 1, "bug_class": "fake", "rationale": "drop", "fix": "none", "severity": "BLOCKER"},
                        {"file": "src/index.rs", "line": 3, "bug_class": "rename_collision", "rationale": "matches internal segment", "fix": "anchor prefix", "severity": "MAJOR"}
                    ]
                }).to_string();
                serde_json::json!({ "choices": [{ "message": { "content": inner } }] }).to_string()
            } else {
                saw_scout = true;
                assert!(
                    req.contains("logic:string_or_prefix_match") && req.contains("[DIFF_MANIFEST]")
                );
                let inner = serde_json::json!({
                    "request_id": "scout-0001", "task_kind": "DIFF_LOGIC_AND_INVARIANT_SCOUT",
                    "cited_lines": [3], "rationale": "unanchored position match", "verdict": "VIOLATION", "confidence": 0.92
                }).to_string();
                serde_json::json!({ "choices": [{ "message": { "content": inner } }] }).to_string()
            };
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).as_bytes(),
            ).unwrap();
        }
        (saw_scout, saw_cross)
    });

    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let ep = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .env("ARCHGATE_SLM_ENDPOINT", &ep)
        .args([
            "scan",
            &repo_arg,
            "--diff",
            "--no-cache",
            "--with-local-slm",
            "--no-autostart-slm",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let (saw_scout, saw_cross) = server.join().unwrap();
    assert!(
        saw_scout && saw_cross,
        "scout={saw_scout} cross={saw_cross}"
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    let val: serde_json::Value = serde_json::from_str(stdout_str(&out).trim()).unwrap();
    assert_eq!(val["slm"]["status"].as_str(), Some("ESCALATED"));
    let findings = val["slm"]["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "RG-SLM-005"));
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "RG-SLM-007" && f["file"] == "src/index.rs")
    );
    assert!(!findings.iter().any(|f| f["file"] == "src/ghost.rs"));
    assert!(!repo.path().join(".archgate").exists() && !repo.path().join(".rattle-gate").exists());
}

#[test]
fn v70_scan_diff_emits_algebraic_proof_obligations_to_stage3a_and_stage3b() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname = \"po_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        repo.path(),
        "src/lib.rs",
        "mod sub;\npub enum Outcome { Ok, Failed }\npub struct Out { pub scale: f32 }\npub struct App { pub scale: f32, pub has_frame: bool }\nimpl App {\n    pub fn reload(&mut self) -> Outcome { Outcome::Ok }\n    pub fn snapshot(&self) -> Out { Out { scale: self.scale } }\n    pub fn run(&mut self) -> f32 { self.scale }\n}\n",
    );
    write_file(
        repo.path(),
        "src/sub.rs",
        "use super::App;\nimpl App { pub fn helper(&mut self) {} }\n",
    );
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "t"],
        &["add", "."],
        &["commit", "-m", "base"],
    ] {
        let out = Command::new("git")
            .current_dir(repo.path())
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", stderr_str(&out));
    }
    write_file(
        repo.path(),
        "src/lib.rs",
        "mod sub;\npub enum Outcome { Ok, Failed }\npub struct Out { pub scale: f32 }\npub struct App { pub scale: f32, pub has_frame: bool }\nimpl App {\n    pub fn reload(&mut self) -> Outcome { Outcome::Ok }\n    pub fn snapshot(&self) -> Out { Out { scale: self.scale } }\n    pub fn run(&mut self) -> f32 {\n        drop(self.reload());\n        self.helper();\n        let _bw = (self.scale - 24.0).max(200.0);\n        if self.has_frame { 1.0 } else { self.scale }\n    }\n}\n",
    );
    write_file(
        repo.path(),
        "src/sub.rs",
        "use super::App;\nimpl App { pub fn helper(&mut self) { let _ = self.run(); } }\n",
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut got_scout_po, mut got_cross_po) = (false, false);
        for _ in 0..8 {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            let mut buf = vec![0_u8; 65536];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let is_cross = req.contains("CrossFileAuditResult");
            let body = if req.starts_with("GET /health") {
                r#"{"status":"ok"}"#.to_owned()
            } else if is_cross {
                got_cross_po = req.contains("[CROSS_FILE_OBLIGATIONS]")
                    && req.contains("PO-COUPLE-001")
                    && req.contains("PO-DERIVED-001");
                let inner = serde_json::json!({"summary":"split impl cycle and derived drift","findings":[{"file":"src/lib.rs","line":8,"bug_class":"couple","rationale":"mutual cycle","fix":"break edge","severity":"MAJOR"}]}).to_string();
                serde_json::json!({ "choices": [{ "message": { "content": inner } }] }).to_string()
            } else {
                got_scout_po |= req.contains("[PROOF_OBLIGATIONS]")
                    && req.contains("PO-CONSERVE-001")
                    && req.contains("PO-BOUND-001");
                let id = if req.contains("scout-0002") {
                    "scout-0002"
                } else {
                    "scout-0001"
                };
                let inner = serde_json::json!({"request_id":id,"task_kind":"DIFF_LOGIC_AND_INVARIANT_SCOUT","cited_lines":[9],"rationale":"PO-CONSERVE-001 violated","verdict":"VIOLATION","confidence":0.91}).to_string();
                serde_json::json!({ "choices": [{ "message": { "content": inner } }] }).to_string()
            };
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            if is_cross {
                break;
            }
        }
        (got_scout_po, got_cross_po)
    });

    let outside = TempDir::new().unwrap();
    let repo_arg = repo.path().to_string_lossy().into_owned();
    let ep = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(outside.path())
        .env("ARCHGATE_SLM_ENDPOINT", &ep)
        .args([
            "scan",
            &repo_arg,
            "--diff",
            "--no-cache",
            "--with-local-slm",
            "--no-autostart-slm",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let (got_scout_po, got_cross_po) = server.join().unwrap();
    assert!(
        got_scout_po && got_cross_po,
        "scout_po={got_scout_po} cross_po={got_cross_po}"
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    let val: serde_json::Value = serde_json::from_str(stdout_str(&out).trim()).unwrap();
    assert_eq!(val["slm"]["status"].as_str(), Some("ESCALATED"));
    assert!(!repo.path().join(".archgate").exists() && !repo.path().join(".rattle-gate").exists());
}
