#[test]
fn v04_transitive_feat_dag_blocks_web_dom_native_leak_without_hardcoding() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};
    use tempfile::TempDir;
    let write_file = |r: &std::path::Path, rel: &str, c: &str| {
        let f = r.join(rel);
        if let Some(p) = f.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(f, c).unwrap();
    };

    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/engine\", \"crates/ui\", \"crates/clean_ui\"]\n",
    );
    write_file(
        tmp.path(),
        "crates/engine/Cargo.toml",
        "[package]\nname = \"custom-engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ntaffy = \"0.5\"\n",
    );
    write_file(tmp.path(), "crates/engine/src/lib.rs", "pub fn lay() {}\n");
    write_file(
        tmp.path(),
        "crates/ui/Cargo.toml",
        "[package]\nname = \"ui-bad\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nweb-dom = []\n[dependencies]\ncustom-engine = { path = \"../engine\" }\n",
    );
    write_file(tmp.path(), "crates/ui/src/lib.rs", "pub fn ui() {}\n");
    write_file(
        tmp.path(),
        "crates/clean_ui/Cargo.toml",
        "[package]\nname = \"ui-clean\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nweb-dom = []\ndesktop = [\"dep:custom-engine\"]\n[dependencies]\ncustom-engine = { path = \"../engine\", optional = true }\n",
    );
    write_file(tmp.path(), "crates/clean_ui/src/lib.rs", "pub fn ok() {}\n");

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let b_res = run_boundary(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
    )
    .unwrap();
    assert!(b_res.violations.iter().any(|d| {
        d.rule_id == "ARCH-FEAT-DAG-003"
            && d.file == "crates/ui/Cargo.toml"
            && d.message.contains("taffy")
    }));
    assert!(
        !b_res
            .violations
            .iter()
            .any(|d| d.rule_id == "ARCH-FEAT-DAG-003" && d.file == "crates/clean_ui/Cargo.toml")
    );

    let a_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = a_res.report.signals.unwrap_or_default();
    assert!(sigs.iter().any(|s| {
        s.rule_id == "ARCH-FEAT-DAG-003"
            && s.file == "crates/ui/Cargo.toml"
            && s.message.contains("taffy")
    }));
}

#[test]
fn v04_cross_file_ffi_tls_and_dead_large_pub_module_signals() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use std::fmt::Write as _;
    let mut dead_mod = String::from("pub const DEAD_SHADER_SRC: &str = \"x\";\n");
    for i in 0..105 {
        writeln!(dead_mod, "fn helper_{i}() -> usize {{ {i} }}").unwrap();
    }
    let mut live_mod = String::from("pub fn live_entry() -> usize { 42 }\n");
    for i in 0..105 {
        writeln!(live_mod, "fn live_h_{i}() -> usize {{ {i} }}").unwrap();
    }
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"v04_ffi_dead\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    for (rel, body) in [
        (
            "src/lib.rs",
            "pub mod ffi;\npub mod session;\npub mod dead_shader;\npub mod live_mod;\npub use dead_shader::DEAD_SHADER_SRC;\npub fn call_live() -> usize { live_mod::live_entry() }\n",
        ),
        (
            "src/ffi.rs",
            "#[unsafe(no_mangle)]\npub extern \"C\" fn init_sdk() -> i32 { 1 }\n",
        ),
        (
            "src/session.rs",
            "use std::cell::RefCell;\nuse std::collections::HashMap;\nthread_local! { static SESSIONS: RefCell<HashMap<i64, i32>> = RefCell::new(HashMap::new()); }\npub fn touch(k: i64) -> Option<i32> { SESSIONS.with(|s| s.try_borrow_mut().ok().and_then(|mut m| m.remove(&k))) }\n",
        ),
        ("src/dead_shader.rs", &dead_mod),
        ("src/live_mod.rs", &live_mod),
    ] {
        std::fs::write(tmp.path().join(rel), body).unwrap();
    }
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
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
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-FFI-TLS-HANDLE-001" && s.file == "src/session.rs"),
        "expected cross-file SIG-FFI-TLS-HANDLE-001 in {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-FACADE-001" && s.file == "src/dead_shader.rs"),
        "expected dead large pub module SIG-FACADE-001 in {sigs:?}"
    );
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-FACADE-001" && s.file == "src/live_mod.rs"),
        "live_mod should not be flagged as dead facade: {sigs:?}"
    );
}

#[test]
fn v04_god_bucket_cohesion_and_bin_lint_gov() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use std::fmt::Write as _;
    use tempfile::TempDir;
    let tmp = TempDir::new().unwrap();
    let wf = |rel: &str, c: &str| {
        let f = tmp.path().join(rel);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, c).unwrap();
    };
    let mut b_fields = String::new();
    for i in 0..8 {
        writeln!(b_fields, "    pub(crate) f{i}: i32,").unwrap();
    }
    wf(
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\", \"crates/app\"]\n[workspace.lints.rust]\nunused_must_use = \"deny\"\n[workspace.lints.clippy]\nlet_underscore_must_use = \"deny\"\n",
    );
    wf(
        "crates/core/Cargo.toml",
        "[package]\nname = \"gb-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints]\nworkspace = true\n",
    );
    wf(
        "crates/core/src/lib.rs",
        "pub mod a;\npub mod b;\npub mod c;\npub(crate) struct Inner {\n    pub(crate) a: a::A,\n    pub(crate) b: b::B,\n    pub(crate) c: c::C,\n}\n",
    );
    for (m, s) in [("a", "A"), ("b", "B"), ("c", "C")] {
        wf(
            &format!("crates/core/src/{m}.rs"),
            &format!("pub(crate) struct {s} {{\n{b_fields}}}\n"),
        );
    }
    wf(
        "crates/app/Cargo.toml",
        "[package]\nname = \"gb-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    wf(
        "crates/app/src/main.rs",
        "fn main() { let v = Some(1).expect(\"boom\"); assert!(v == 1); }\n",
    );

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let a_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(
        a_res
            .report
            .cohesion
            .iter()
            .any(|c| c.rule_id() == "COH-005")
    );
    assert!(
        a_res
            .report
            .hygiene
            .iter()
            .any(|h| h.kind == "LINT-GOV-002" && h.file == "crates/app/Cargo.toml")
    );
    assert!(
        a_res
            .report
            .hygiene
            .iter()
            .any(|h| h.kind == "LINT-GOV-002" && h.file == "crates/app/src/main.rs")
    );
}

#[test]
fn v04_unreachable_cheat_vacuous_assert_and_cfg_slice_self_gate() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let tmp = make_temp_crate(
        "v04_ast_gates",
        &[
            (
                "src/lib.rs",
                "pub fn bad_unreach(x: Option<i32>) -> i32 { let Some(v) = x else { unreachable!(\"bad\") }; v }\npub fn ok_some(x: Option<i32>) -> i32 { x.unwrap_or(0) }\n#[cfg(test)] mod tests {\n    #[test] fn vacuous() { let o = Some(1); if let Some(v) = o { assert_eq!(v, 1); } }\n}\n",
            ),
            (
                "tests/anti_hardcode.rs",
                "#[test] fn self_gate() { let s = \"a\\n#[cfg(test)]\\nb\"; let cut = s.split_inclusive('\\n').find(|l| l.trim_start() == \"#[cfg(test)]\"); assert!(cut.is_some()); }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let b_res = run_boundary(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
    )
    .unwrap();
    assert!(
        b_res
            .violations
            .iter()
            .any(|d| d.message.contains("CHEAT-UNREACHABLE-001")),
        "missing CHEAT-UNREACHABLE-001 in {:?}",
        b_res.violations
    );
    assert!(
        b_res
            .violations
            .iter()
            .any(|d| d.message.contains("FAKE-TEST-009")),
        "missing FAKE-TEST-009 in {:?}",
        b_res.violations
    );

    let a_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = a_res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-TEST-AST-LOCK-001" && s.detail.contains("#[cfg(test)]"))
    );
}

#[test]
fn v04_default_full_scan_and_derived_utf8_slice() {
    use std::process::Command;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"v04_scan_env\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), "pub fn slice_utf8(src: &str, cursor: usize) -> &str {\n    let rest = &src[cursor..];\n    &rest[..4]\n}\n").unwrap();
    std::fs::write(
        tmp.path().join(".gitignore"),
        "target/\n.archgate/\n.agents/.state/\n",
    )
    .unwrap();
    for args in [&["init"][..], &["add", "."], &["commit", "-m", "init"]] {
        let o = Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@a.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(tmp.path())
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    let out_default = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(tmp.path())
        .env_remove("ARCHGATE_FULL_SCAN")
        .args(["audit", "--scip", "off"])
        .output()
        .unwrap();
    let stdout_default = String::from_utf8(out_default.stdout).unwrap();
    let default_val: serde_json::Value = serde_json::from_str(stdout_default.trim()).unwrap();
    assert_eq!(
        default_val["touched"], 0,
        "expected touched-only diff mode without ARCHGATE_FULL_SCAN: {stdout_default}"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .current_dir(tmp.path())
        .env("ARCHGATE_FULL_SCAN", "1")
        .args(["audit", "--scip", "off"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let full_val: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert!(
        full_val.get("touched").is_none(),
        "expected full-repo mode with ARCHGATE_FULL_SCAN=1: {stdout}"
    );
    let full_sigs = full_val["signals"].as_array().unwrap();
    assert!(
        full_sigs
            .iter()
            .any(|s| s["rule_id"] == "SIG-UTF8-SLICE-001"
                && s["detail"].as_str().is_some_and(|d| d.contains("rest"))),
        "expected derived utf8 slice hit with ARCHGATE_FULL_SCAN=1 in {full_sigs:?}"
    );

    let scan_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .args(["scan", "--no-cache", "--format", "json"])
        .arg(tmp.path())
        .output()
        .unwrap();
    let scan_stdout = String::from_utf8(scan_out.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&scan_stdout).unwrap();
    assert_eq!(val["scope"], "full");
    let sigs = val["audit"]["signals"].as_array().unwrap();
    assert!(
        sigs.iter().any(|s| s["rule_id"] == "SIG-UTF8-SLICE-001"
            && s["detail"].as_str().is_some_and(|d| d.contains("rest"))),
        "expected derived utf8 slice hit in {sigs:?}"
    );
}
