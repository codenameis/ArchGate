use std::path::Path;

use tempfile::TempDir;

use archgate::audit::{
    AuditBaselineMode, AuditError, AuditFormat, AuditOptions, AuditScopeMode, run_audit,
};
use archgate::scip::ScipMode;
use archgate::vcs::GitMode;
use archgate::workspace::{AgentEnv, WorkspaceError, WorkspacePaths};

use crate::fixtures::{make_temp_crate, run_git, write_file};

#[test]
fn audit_helper_shattering_and_allow_debt_with_blame_age() {
    let shatter_src = "fn step1(x: i32) -> i32 { x + 1 }\nfn step2(x: i32) -> i32 { x * 2 }\nfn step3(x: i32) -> i32 { x - 3 }\nfn five_args(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 { a + b + c + d + e }\nfn reused(x: i32) -> i32 { x + 7 }\nfn good_split(a: i32, b: i32, c: i32) -> i32 { a + b + c }\nfn rec(n: i32) -> i32 { if n <= 0 { 0 } else { rec(n - 1) } }\npub fn entry(v: i32) -> i32 {\n    let x = step1(v);\n    let y = step2(x);\n    let z = step3(y) + five_args(v, 1, 2, 3, 4);\n    reused(z) + reused(v)\n}\npub fn clean_caller(v: i32) -> i32 {\n    good_split(v, 1, 2) + rec(3)\n}\n";
    let debt_src = "#[allow(dead_code)]\nfn unused_legacy() {}\n#[expect(clippy::cast_precision_loss, reason = \"bounded\")]\npub fn valid_cast(n: u64) -> f64 { n as f64 }\n";
    let repo = make_temp_crate(
        "hygiene_demo",
        &[
            ("src/lib.rs", "pub mod shatter;\npub mod debt;\n"),
            ("src/shatter.rs", shatter_src),
            ("src/debt.rs", debt_src),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            now_unix_secs: Some(2_000_000_000),
            max_hygiene: 20,
            ..AuditOptions::default()
        },
    )
    .unwrap();

    assert_eq!(res.exit_code, 1);
    let shattered: Vec<&str> = res
        .report
        .hygiene
        .iter()
        .filter(|h| h.kind == "helper_shattering")
        .map(|h| h.symbol.as_str())
        .collect();
    for expected in ["step1", "step2", "step3", "five_args"] {
        assert!(
            shattered.contains(&expected),
            "missing {expected} in {shattered:?}"
        );
    }
    assert!(!shattered.contains(&"reused"));
    assert!(!shattered.contains(&"good_split"));
    assert!(!shattered.contains(&"rec"));

    let debts: Vec<_> = res
        .report
        .hygiene
        .iter()
        .filter(|h| h.kind == "allow_debt")
        .collect();
    assert_eq!(debts.len(), 1);
    assert_eq!(debts[0].file, "src/debt.rs");
    assert_eq!(debts[0].line, 1);
    assert!(debts[0].age_days.is_some());
}

#[test]
fn audit_shotgun_hidden_with_hot_fns_and_sibling_exclusion() {
    let repo = make_temp_crate(
        "shotgun_demo",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\npub mod guard;\n"),
            ("src/a.rs", "pub fn hot_a() -> i32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn hot_b() -> i32 {\n    1\n}\n"),
            ("src/guard.rs", "pub mod shell;\npub fn g() -> i32 { 1 }\n"),
            ("src/guard/shell.rs", "pub fn sh() -> i32 { 1 }\n"),
            (
                "boundaries.toml",
                "[[zones]]\nname = \"app\"\nprofile = \"application\"\nmodules = [\"a\", \"b\", \"guard\"]\nallow_intra_zone = true\n",
            ),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);

    for n in 2..=4 {
        write_file(
            repo.path(),
            "src/a.rs",
            &format!("pub fn hot_a() -> i32 {{\n    {n}\n}}\n"),
        );
        write_file(
            repo.path(),
            "src/b.rs",
            &format!("pub fn hot_b() -> i32 {{\n    {n}\n}}\n"),
        );
        run_git(repo.path(), &["add", "src/a.rs", "src/b.rs"]);
        run_git(repo.path(), &["commit", "-m", &format!("ab{n}")]);
    }
    for n in 2..=4 {
        write_file(
            repo.path(),
            "src/guard.rs",
            &format!("pub mod shell;\npub fn g() -> i32 {{ {n} }}\n"),
        );
        write_file(
            repo.path(),
            "src/guard/shell.rs",
            &format!("pub fn sh() -> i32 {{ {n} }}\n"),
        );
        run_git(repo.path(), &["add", "src/guard.rs", "src/guard/shell.rs"]);
        run_git(repo.path(), &["commit", "-m", &format!("sib{n}")]);
    }

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 1);
    let hidden = res
        .report
        .shotgun
        .iter()
        .find(|s| s.rule_id == "SHOTGUN-HIDDEN")
        .unwrap();
    assert_eq!(hidden.files, vec!["src/a.rs", "src/b.rs"]);
    assert_eq!(hidden.co_change_count, 4);
    assert!(
        hidden
            .hot_fns
            .iter()
            .any(|h| h.function == "hot_a" && h.commit_count == 4)
    );
    assert!(
        hidden
            .hot_fns
            .iter()
            .any(|h| h.function == "hot_b" && h.commit_count == 4)
    );
    assert!(
        !res.report
            .shotgun
            .iter()
            .any(|s| s.files.contains(&"src/guard.rs".to_owned()))
    );
}

#[test]
fn audit_touched_only_isolation_and_zero_change_exit() {
    let legacy_src = "#[cfg(feature = \"gpu\")] pub fn g1() {}\n#[cfg(feature = \"gpu\")] pub fn g2() {}\n#[cfg(feature = \"gpu\")] pub fn g3() {}\n#[cfg(feature = \"gpu\")] pub fn g4() {}\n";
    let repo = make_temp_crate(
        "touched_demo",
        &[
            ("src/lib.rs", "pub mod legacy;\npub mod clean;\n"),
            ("src/legacy.rs", legacy_src),
            ("src/clean.rs", "pub fn ok() -> i32 { 1 }\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let zero_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::TouchedOnly,
            scip_mode: ScipMode::Auto,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(zero_res.exit_code, 0);
    assert_eq!(
        zero_res.output,
        "{\"status\":\"ok\",\"touched\":0,\"scip\":\"skipped_no_changes\",\"skipped\":[],\"cohesion\":[],\"shotgun\":[],\"hygiene\":[]}\n"
    );

    write_file(repo.path(), "src/clean.rs", "pub fn ok() -> i32 { 2 }\n");
    let touched_clean = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::TouchedOnly,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(touched_clean.exit_code, 0);
    assert_eq!(touched_clean.report.cohesion, Vec::new());
}

#[test]
fn audit_baseline_write_guards_and_diff_ratchet() {
    let legacy_src = "#[cfg(feature = \"gpu\")] pub fn g1() {}\n#[cfg(feature = \"gpu\")] pub fn g2() {}\npub fn mid() {}\n#[cfg(feature = \"gpu\")] pub fn g3() {}\n#[cfg(feature = \"gpu\")] pub fn g4() {}\n";
    let repo = make_temp_crate(
        "ratchet_demo",
        &[
            ("src/lib.rs", "pub mod legacy;\npub mod clean;\n"),
            ("src/legacy.rs", legacy_src),
            ("src/clean.rs", "pub fn ok() -> i32 { 1 }\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let agent_deny = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: true,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        agent_deny,
        AuditError::Workspace(WorkspaceError::AgentForbiddenFlag(_))
    ));

    let missing_unlock = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: false,
            agent_env: AgentEnv::new(false),
            ..AuditOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(missing_unlock, AuditError::UnlockConfigRequired));

    let diff_opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::On,
        baseline_mode: AuditBaselineMode::Diff,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    run_audit(
        &paths,
        &AuditOptions {
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: true,
            agent_env: AgentEnv::new(false),
            ..diff_opts.clone()
        },
    )
    .unwrap();
    assert!(paths.root.join(".archgate/baseline.json").is_file());

    let diff_ok = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(diff_ok.exit_code, 0);
    assert_eq!(diff_ok.report.ratchet.as_ref().unwrap().new_count, 0);

    write_file(
        repo.path(),
        "src/lib.rs",
        "pub mod legacy;\npub mod clean;\npub mod new_bad;\n",
    );
    write_file(repo.path(), "src/new_bad.rs", legacy_src);
    let diff_new = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(diff_new.exit_code, 1);
    assert_eq!(diff_new.report.cohesion[0].primary_file(), "src/new_bad.rs");

    write_file(repo.path(), "src/legacy.rs", "pub fn fixed() {}\n");
    let resolved = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(resolved.report.ratchet.as_ref().unwrap().resolved_count, 1);
}

#[test]
fn archgate_self_audit_full_repo_is_clean() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = TempDir::new().unwrap();
    for file in ["Cargo.toml", "Cargo.lock", "boundaries.toml"] {
        let src = manifest_dir.join(file);
        if src.is_file() {
            std::fs::copy(src, tmp.path().join(file)).unwrap();
        }
    }
    for folder in ["src", "tests"] {
        for entry in walkdir::WalkDir::new(manifest_dir.join(folder)) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let rel = entry.path().strip_prefix(manifest_dir).unwrap();
                let dest = tmp.path().join(rel);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                std::fs::copy(entry.path(), dest).unwrap();
            }
        }
    }

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Auto,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();

    assert_eq!(res.output.lines().count(), 1);
    let parsed: serde_json::Value = serde_json::from_str(res.output.trim()).unwrap();
    assert_eq!(parsed["status"], "ok", "self-audit failed: {}", res.output);
    assert_eq!(parsed["cohesion"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["shotgun"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["hygiene"].as_array().unwrap().len(), 0);
    assert_eq!(res.exit_code, 0);
}

#[test]
fn v64_scan_reports_capped_hygiene_total() {
    use std::fmt::Write as _;

    let mut body = String::from("pub fn live() -> i32 { 1 }\n");
    for i in 0..55 {
        writeln!(body, "#[allow(dead_code)]\nfn dead_{i}() {{}}").unwrap();
    }
    let tmp = make_temp_crate("capped_hygiene", &[("src/lib.rs", &body)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

    let capped = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            max_hygiene: 10,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(capped.report.hygiene.len(), 10);
    assert_eq!(capped.report.hygiene_total, Some(55));

    let uncapped = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            max_hygiene: 100,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(uncapped.report.hygiene.len(), 55);
    assert_eq!(uncapped.report.hygiene_total, None);

    let repo_arg = tmp.path().to_string_lossy().into_owned();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = archgate::cli::run_with_io(
        [
            "archgate",
            "scan",
            &repo_arg,
            "--no-cache",
            "--format",
            "text",
        ],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out,
        &mut err,
    );
    assert_eq!(code, std::process::ExitCode::from(1));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("hygiene=50/55"),
        "expected hygiene=50/55 in scan text output, got:\n{text}"
    );
}

#[test]
fn audit_v6_plus_survivability_facade_lint_and_vacuous_rules_fire_on_bad_and_stay_quiet_on_good() {
    let bad_manifest = concat!(
        "[package]\nname = \"web_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        "[features]\nweb-dom = []\n",
        "[dependencies]\ntokio = \"1\"\n",
        "[lints.clippy]\ntodo = \"deny\"\n",
    );
    let bad_lib = concat!(
        "use std::cell::RefCell;\nuse std::collections::HashMap;\nuse std::hash::{Hash, Hasher};\n",
        "pub trait HardwareSink { fn send(&self); }\npub struct MockHardwareSink;\n",
        "impl HardwareSink for MockHardwareSink { fn send(&self) {} }\n",
        "pub fn bad_unreach(opt: Option<i32>) -> i32 { match opt { Some(v) => v, None => unreachable!(\"missing\") } }\n",
        "pub fn bad_float(det: f32, v: f32, lo: f32, hi: f32) -> f32 { if det <= 1e-6 { return 0.0; } v.clamp(lo, hi) }\n",
        "pub fn bad_utf8(src: &str, cursor: usize) -> bool { let rest = &src[cursor..]; &rest[..4] == \"test\" }\n",
        "pub fn bad_drop(cell: &RefCell<Vec<i32>>) { let mut g = cell.borrow_mut(); g.clear(); }\n",
        "pub fn bad_io(p: &std::path::Path) -> bool { p.is_file() }\n",
        "pub fn bad_hash(s: &S, h: &mut impl Hasher) { let S { a, .. } = s; a.hash(h); }\n",
        "pub struct S { pub a: i32, pub b: i32 }\npub struct Scratch { pub rects: Vec<i32> }\n",
        "pub fn render_frame(scratch: &mut Scratch) { let _ = std::mem::take(&mut scratch.rects); }\n",
        "fn helper(_flag: bool) {}\npub fn bench_loop() { helper(false); helper(true); }\n",
        "thread_local! { static MAP: RefCell<HashMap<i32, i32>> = RefCell::new(HashMap::new()); }\n",
        "#[unsafe(no_mangle)] pub extern \"C\" fn c_api() { let _ = MAP.with(|m| m.try_borrow_mut().ok()); }\n",
        "#[cfg(test)] mod tests { #[test] fn vacuous() { let o: Option<i32> = None; if let Some(v) = o { assert_eq!(v, 1); } } }\n",
    );
    let tmp = TempDir::new().unwrap();
    write_file(tmp.path(), "Cargo.toml", bad_manifest);
    write_file(tmp.path(), "src/lib.rs", bad_lib);
    write_file(
        tmp.path(),
        "src/main.rs",
        "#![forbid(unsafe_code)]\nfn main() { let _ = web_demo::MockHardwareSink; }\n",
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.unwrap_or_default();
    let rules: std::collections::BTreeSet<&str> =
        signals.iter().map(|s| s.rule_id.as_str()).collect();
    for expected in [
        "LINT-GOV-002",
        "ARCH-FEAT-DAG-003",
        "CHEAT-UNREACHABLE-001",
        "SIG-FLOAT-NAN-GUARD-001",
        "SIG-UTF8-SLICE-001",
        "SIG-REFCELL-DROP-001",
        "SIG-FFI-TLS-HANDLE-001",
        "SIG-FAKE-PERF-002",
        "SIG-HASH-WILDCARD-001",
        "SIG-FACADE-001",
        "TEST-VACUOUS-ASSERT-002",
    ] {
        assert!(
            rules.contains(expected),
            "missing rule {expected} in {rules:?}"
        );
    }
}

#[test]
fn audit_v6_plus_clean_fixture_emits_no_survivability_signals() {
    // Verify clean fixed form produces zero of those signals.
    let good_manifest = concat!(
        "[package]\nname = \"clean_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        "[lints.rust]\nunsafe_op_in_unsafe_fn = \"deny\"\nunused_must_use = \"deny\"\nlet_underscore_drop = \"deny\"\n",
        "[lints.clippy]\nunwrap_used = \"deny\"\nexpect_used = \"deny\"\npanic = \"deny\"\nunreachable = \"deny\"\n",
        "todo = \"deny\"\nunimplemented = \"deny\"\ndbg_macro = \"deny\"\nperf = \"deny\"\n",
        "let_underscore_must_use = \"deny\"\nallow_attributes = \"deny\"\ndisallowed_methods = \"deny\"\n",
        "disallowed_macros = \"deny\"\nawait_holding_lock = \"deny\"\nawait_holding_refcell_ref = \"deny\"\n",
    );
    let good_lib = concat!(
        "#![forbid(unsafe_code)]\n",
        "pub trait HardwareSink { fn send(&self); }\n",
        "pub struct RealHardwareSink;\n",
        "impl HardwareSink for RealHardwareSink { fn send(&self) {} }\n",
        "pub fn ok_float(det: f32, v: f32, lo: f32, hi: f32) -> f32 {\n",
        "    if !det.is_finite() || det <= 1e-6 { return 0.0; }\n",
        "    let safe_hi = hi.max(lo);\n",
        "    v.clamp(lo, safe_hi)\n",
        "}\n",
        "pub fn ok_utf8(src: &str, cursor: usize) -> bool {\n",
        "    src.get(cursor..).is_some_and(|r| r.starts_with(\"test\"))\n",
        "}\n",
        "#[cfg(test)] mod tests {\n",
        "    #[test] fn solid() { let v = Some(1); assert_eq!(v, Some(1)); }\n",
        "}\n",
    );
    let good_tmp = TempDir::new().unwrap();
    write_file(good_tmp.path(), "Cargo.toml", good_manifest);
    write_file(good_tmp.path(), "src/lib.rs", good_lib);
    let good_paths = WorkspacePaths::new(good_tmp.path(), None).unwrap();
    let good_res = run_audit(
        &good_paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let good_rules: Vec<String> = good_res
        .report
        .signals
        .unwrap_or_default()
        .into_iter()
        .map(|s| format!("{}:{}", s.rule_id, s.detail))
        .collect();
    assert!(
        good_rules.is_empty(),
        "unexpected signals on clean fixture: {good_rules:?}"
    );
}

#[test]
fn audit_v6_plus_pure_lib_sans_io_and_god_bucket_rules() {
    use std::fmt::Write as _;

    let mut fields = String::new();
    for i in 0..42 {
        writeln!(fields, "    pub f{i}: i32,").unwrap();
    }
    let mut lib_src = format!(
        "#![forbid(unsafe_code)]\npub struct GodBucket {{\n{fields}}}\npub fn bad_io(p: &std::path::Path) -> bool {{ p.is_file() }}\n"
    );
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"pure_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    for i in 0..10 {
        writeln!(lib_src, "mod u{i};").unwrap();
        write_file(
            tmp.path(),
            &format!("src/u{i}.rs"),
            "use crate::GodBucket;\npub fn touch(_: &GodBucket) {}\n",
        );
    }
    write_file(tmp.path(), "src/lib.rs", &lib_src);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.unwrap_or_default();
    let rules: std::collections::BTreeSet<&str> =
        signals.iter().map(|s| s.rule_id.as_str()).collect();
    assert!(
        rules.contains("ARCH-SANS-IO-002"),
        "missing ARCH-SANS-IO-002 in {rules:?}"
    );
    assert!(
        rules.contains("COH-GOD-BUCKET-005"),
        "missing COH-GOD-BUCKET-005 in {rules:?}"
    );
}

#[test]
fn survivability_and_partial_destructure_skip_none_guarded_and_thin_dispatchers() {
    let lib_src = concat!(
        "use std::cell::RefCell;\n",
        "use std::hash::{Hash, Hasher};\n",
        "pub struct Inner { a: i32 }\n",
        "pub enum Prim { Box { x: i32, y: i32 }, Img { id: u32 }, Wrap(Inner) }\n",
        "fn hash_box(h: &mut impl Hasher, p: &Prim) { let _ = (h, p); }\n",
        "fn hash_img(h: &mut impl Hasher, p: &Prim) { let _ = (h, p); }\n",
        "pub fn hash_clean(p: &Prim, h: &mut impl Hasher) {\n",
        "    match p {\n",
        "        Prim::Box { .. } => hash_box(h, p),\n",
        "        Prim::Img { .. } => { hash_img(h, p); }\n",
        "        Prim::Wrap(_) => hash_box(h, p),\n",
        "    }\n",
        "}\n",
        "pub fn hash_bad(p: &Prim, h: &mut impl Hasher) {\n",
        "    match p {\n",
        "        Prim::Box { x, .. } => x.hash(h),\n",
        "        Prim::Img { .. } => {}\n",
        "        Prim::Wrap(_) => {}\n",
        "    }\n",
        "}\n",
        "pub fn hash_decoy_and_nested(p: &Prim, h: &mut impl Hasher) {\n",
        "    match p {\n",
        "        Prim::Box { .. } => (|_| {})(p),\n",
        "        Prim::Img { .. } => std::mem::forget(p),\n",
        "        Prim::Wrap(Inner { a: _, .. }) => hash_box(h, p),\n",
        "    }\n",
        "}\n",
        "pub fn init_none_once(slot: &RefCell<Option<Vec<u8>>>) {\n",
        "    let mut cell = slot.borrow_mut();\n",
        "    if cell.is_none() { *cell = Some(Vec::new()); }\n",
        "}\n",
        "pub fn overwrite_guards(slot: &RefCell<Option<Vec<u8>>>, svc: &mut Svc) {\n",
        "    let mut cell = slot.borrow_mut();\n",
        "    if cell.is_none() { cell.replace(Vec::new()); *cell = Some(vec![1]); }\n",
        "    if cell.is_none() { let _ = std::mem::replace(&mut *cell, Some(Vec::new())); *cell = Some(vec![1]); }\n",
        "    if cell.is_none() { svc.populate(&mut cell); *cell = Some(vec![1]); }\n",
        "    if cell.is_none() { while { *cell = Some(Vec::new()); false } {} }\n",
        "    if cell.is_none() { *cell = { *cell = Some(Vec::new()); Some(vec![1]) }; }\n",
        "    if cell.is_none() { for _ in 0..2 { *cell = Some(Vec::new()); } }\n",
        "    *cell = Some(Vec::new());\n",
        "}\n",
    );
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"fp_guard\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(tmp.path(), "src/lib.rs", lib_src);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.unwrap_or_default();
    let lines_for = |r: &str| -> Vec<usize> {
        signals
            .iter()
            .filter(|s| s.rule_id == r)
            .map(|s| s.line)
            .collect()
    };
    assert_eq!(
        lines_for("SIG-REFCELL-DROP-001"),
        vec![34, 35, 36, 37, 38, 39, 40]
    );
    assert_eq!(lines_for("SIG-HASH-WILDCARD-001"), vec![16, 17, 23, 24, 25]);
    assert_eq!(
        lines_for("SIG-PARTIAL-DESTRUCTURE-001"),
        vec![16, 17, 23, 24, 25]
    );
}

#[test]
fn v63_audit_over_slice_topdown_and_omnibus_types() {
    use std::fmt::Write as _;

    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"core_app\", \"ui-types\"]\n",
    );
    write_file(
        tmp.path(),
        "core_app/Cargo.toml",
        "[package]\nname = \"core_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "ui-types/Cargo.toml",
        "[package]\nname = \"ui-types\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "ui-types/src/lib.rs",
        "pub struct A { x: i32 }\npub struct B { x: i32 }\npub struct C { x: i32 }\npub struct D { x: i32 }\npub enum E { On, Off }\n",
    );
    write_file(
        tmp.path(),
        "core_app/src/lib.rs",
        "pub mod sliced;\npub mod topdown_bad;\npub mod big_split;\n",
    );
    write_file(
        tmp.path(),
        "core_app/src/sliced.rs",
        "mod detail;\npub fn run() -> i32 { detail::val() }\n",
    );
    write_file(
        tmp.path(),
        "core_app/src/sliced/detail.rs",
        "pub(super) fn val() -> i32 { 7 }\n",
    );
    let mut big_child = String::new();
    for i in 0..520 {
        writeln!(big_child, "pub(super) fn k_{i}() -> i32 {{ {i} }}").unwrap();
    }
    write_file(
        tmp.path(),
        "core_app/src/big_split.rs",
        "mod heavy;\npub fn run() -> i32 { heavy::k_0() }\n",
    );
    write_file(tmp.path(), "core_app/src/big_split/heavy.rs", &big_child);

    let mut bottom_up = String::new();
    bottom_up.push_str("fn h1(x: i32) -> i32 { x + 1 }\nfn h2(x: i32) -> i32 { x + 2 }\n");
    for i in 0..80 {
        writeln!(bottom_up, "const PAD_{i}: i32 = {i};").unwrap();
    }
    bottom_up.push_str("pub fn public_entry(x: i32) -> i32 { h1(x) + h2(x) + PAD_0 }\n");
    write_file(tmp.path(), "core_app/src/topdown_bad.rs", &bottom_up);

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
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
    assert_eq!(res.exit_code, 0, "hygiene={:?}", res.report.hygiene);
    let hyg = &res.report.hygiene;
    assert!(
        hyg.iter()
            .any(|h| h.kind == "HYG-OVER-SLICE-001" && h.file == "core_app/src/sliced.rs")
    );
    assert!(
        !hyg.iter()
            .any(|h| h.kind == "HYG-OVER-SLICE-001" && h.file == "core_app/src/big_split.rs")
    );
    assert!(
        hyg.iter()
            .any(|h| h.kind == "HYG-LAYOUT-TOPDOWN-001" && h.file == "core_app/src/topdown_bad.rs")
    );
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-OMNIBUS-TYPES-CRATE-001" && s.file == "ui-types/src/lib.rs")
    );
}

#[test]
fn v63_audit_shallow_wrapper_mirror_dto_god_struct_and_encap_leak() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"core_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "src/lib.rs",
        "pub mod wrappers;\npub mod mirrors;\npub mod god;\npub mod p1;\npub mod p2;\n",
    );
    write_file(tmp.path(), "src/p1.rs", "pub fn a() -> i32 { 1 }\n");
    write_file(tmp.path(), "src/p2.rs", "pub fn b() -> i32 { 2 }\n");
    let wrappers_src = concat!(
        "fn base(x: i32) -> i32 { x + 1 }\n",
        "fn hop2(x: i32) -> i32 { base(x) }\n",
        "fn hop1(x: i32) -> i32 { hop2(x) }\n",
        "pub fn entry(x: i32) -> i32 { hop1(x) }\n",
        "pub struct Inner;\n",
        "impl Inner {\n",
        "    pub fn a(&self, x: i32) -> i32 { x + 1 }\n",
        "    pub fn b(&self, x: i32) -> i32 { x + 2 }\n",
        "    pub fn c(&self, x: i32) -> i32 { x + 3 }\n",
        "    pub fn d(&self, x: i32) -> i32 { x + 4 }\n",
        "}\n",
        "pub struct Mid { inner: Inner }\n",
        "impl Mid {\n",
        "    pub fn a(&self, x: i32) -> i32 { self.inner.a(x) }\n",
        "    pub fn b(&self, x: i32) -> i32 { self.inner.b(x) }\n",
        "    pub fn c(&self, x: i32) -> i32 { self.inner.c(x) }\n",
        "    pub fn d(&self, x: i32) -> i32 { self.inner.d(x) }\n",
        "}\n",
        "#[repr(transparent)]\n",
        "pub struct WrapNewtype(Inner);\n",
        "impl WrapNewtype {\n",
        "    pub fn a(&self, x: i32) -> i32 { self.0.a(x) }\n",
        "    pub fn b(&self, x: i32) -> i32 { self.0.b(x) }\n",
        "    pub fn c(&self, x: i32) -> i32 { self.0.c(x) }\n",
        "    pub fn d(&self, x: i32) -> i32 { self.0.d(x) }\n",
        "}\n",
    );
    write_file(tmp.path(), "src/wrappers.rs", wrappers_src);
    let mirrors_src = concat!(
        "pub struct CfgA { pub a: i32, pub b: i32, pub c: i32, pub d: i32 }\n",
        "pub struct CfgB { pub a: i32, pub b: i32, pub c: i32, pub d: i32 }\n",
        "impl From<CfgA> for CfgB {\n",
        "    fn from(s: CfgA) -> Self {\n",
        "        Self { a: s.a, b: s.b, c: s.c, d: s.d }\n",
        "    }\n",
        "}\n",
    );
    write_file(tmp.path(), "src/mirrors.rs", mirrors_src);
    let god_src = concat!(
        "use std::collections::HashMap;\n",
        "pub struct GodState {\n",
        "    pub(crate) map: HashMap<u32, u32>,\n",
        "    a: i32, b: i32, c: i32, d: i32, e: i32,\n",
        "    f: i32, g: i32, h: i32, i: i32,\n",
        "}\n",
        "impl GodState {\n",
        "    pub fn set_a(&mut self, v: i32) { self.a = v; }\n",
        "    pub fn set_f(&mut self, v: i32) { self.f = v; }\n",
        "}\n",
    );
    write_file(tmp.path(), "src/god.rs", god_src);

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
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
    assert_eq!(res.exit_code, 0, "hygiene={:?}", res.report.hygiene);
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-SHALLOW-WRAPPER-001" && s.detail.contains("chain:entry"))
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-SHALLOW-WRAPPER-001" && s.detail.contains("struct:Mid"))
    );
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-SHALLOW-WRAPPER-001" && s.detail.contains("WrapNewtype"))
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-MIRROR-DTO-001" && s.file == "src/mirrors.rs")
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-GOD-STRUCT-001" && s.file == "src/god.rs")
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.file == "src/god.rs")
    );
}

#[test]
fn v64_float_nan_guard_precision_and_true_positives() {
    let src = concat!(
        "pub fn int_clamp(width: u32, max_dim: u32) -> u32 { width.clamp(1, max_dim) }\n",
        "pub fn const_expr_clamp(dt: f32) -> f32 { dt.clamp(1.0 / 2000.0, 0.05) }\n",
        "pub fn literal_max_clamp(scroll: f32, raw: f32) -> f32 { let hi = raw.max(0.0); scroll.clamp(0.0, hi) }\n",
        "pub fn inline_max_clamp(scroll: f32, raw: f32) -> f32 { scroll.clamp(0.0, raw.max(0.0)) }\n",
        "pub fn guarded_clamp(v: f32, lo: f32, hi: f32) -> f32 { if lo <= hi && lo.is_finite() && hi.is_finite() { v.clamp(lo, hi) } else { 0.0 } }\n",
        "pub fn bad_dynamic(scroll: f32, max_scroll: f32) -> f32 { scroll.clamp(0.0, max_scroll) }\n",
        "pub struct M { pub radius: f32 }\n",
        "pub fn bad_radius(m: M) -> bool { m.radius <= 0.0 }\n",
        "const RGB_SCALE_MAX: f32 = 255.0;\n",
        "pub fn ok_const_clamp(v: f32) -> f32 { v.clamp(0.0, RGB_SCALE_MAX) }\n",
        "const BAD_NAN: f32 = f32::NAN;\n",
        "pub fn bad_const_nan(v: f32) -> f32 { v.clamp(0.0, BAD_NAN) }\n",
        "const MAX: f32 = 1.0;\n",
        "pub fn shadowed_param(v: f32, MAX: f32) -> f32 { v.clamp(0.0, MAX) }\n",
        "#[cfg(feature = \"a\")] const HI: f32 = 1.0;\n",
        "#[cfg(not(feature = \"a\"))] const HI: f32 = 2.0;\n",
        "pub fn bad_cfg_conflict(v: f32) -> f32 { v.clamp(0.0, HI) }\n",
        "const U8_SCALE: f32 = u8::MAX as f32;\n",
        "pub fn ok_u8_cast(v: f32) -> f32 { v.clamp(0.0, U8_SCALE) }\n",
        "pub fn fn_local_const_shadow(v: f32) -> f32 { const MAX: f32 = f32::NAN; v.clamp(0.0, MAX) }\n",
        "mod sub { pub fn f(v: f32) -> f32 { v.clamp(0.0, MAX) } }\n",
        "const OVERFLOW_F32: f32 = 1e39_f64 as f32;\n",
        "pub fn bad_f32_overflow(v: f32) -> f32 { v.clamp(0.0, OVERFLOW_F32) }\n",
    );
    let tmp = make_temp_crate("v64_float_prec", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let lines: Vec<usize> = res
        .report
        .signals
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    assert_eq!(
        lines,
        vec![6, 8, 12, 14, 17, 20, 21, 23],
        "unexpected float findings lines: {lines:?}"
    );
}

#[test]
fn v64_utf8_slice_ast_provenance_and_anti_name_spoof() {
    let src = concat!(
        "pub fn clamp_to_char_boundary_floor(text: &str, mut byte_idx: usize) -> usize {\n",
        "    byte_idx = byte_idx.min(text.len());\n",
        "    while byte_idx > 0 && !text.is_char_boundary(byte_idx) { byte_idx -= 1; }\n",
        "    byte_idx\n",
        "}\n",
        "pub fn fake_char_boundary(_text: &str, byte_idx: usize) -> usize { byte_idx }\n",
        "pub fn ok_helper(text: &str, n: usize) -> &str { let c = clamp_to_char_boundary_floor(text, n); &text[..c] }\n",
        "pub fn ok_iter(text: &str) -> &str { for (i, _) in text.char_indices() { return &text[..i]; } \"\" }\n",
        "pub fn bad_spoof(text: &str, n: usize) -> &str { let c = fake_char_boundary(text, n); &text[..c] }\n",
        "pub fn bad_inclusive(text: &str, n: usize) -> &str { let c = clamp_to_char_boundary_floor(text, n); &text[..=c] }\n",
        "pub fn ok_is_ascii(hex: &str) -> &str { if !hex.is_ascii() { return \"\"; } &hex[0..2] }\n",
        "pub fn ok_hex_all(hex: &str) -> &str { if !hex.bytes().all(|b| b.is_ascii_hexdigit()) { return \"\"; } &hex[0..2] }\n",
        "pub fn bad_non_ascii_all(hex: &str) -> &str { if !hex.bytes().all(|b| b != b'x') { return \"\"; } &hex[0..2] }\n",
        "pub fn unproven_ret(text: &str, n: usize) -> usize { let _ = text.floor_char_boundary(n); n }\n",
        "pub fn bad_unproven_ret(text: &str, n: usize) -> &str { let c = unproven_ret(text, n); &text[..c] }\n",
        "pub fn pick(n: usize, a: &str, _b: &str) -> usize { a.floor_char_boundary(n) }\n",
        "pub fn ok_pick(a: &str, b: &str, n: usize) -> &str { let c = pick(n, a, b); &a[..c] }\n",
        "pub fn bad_pick(a: &str, b: &str, n: usize) -> &str { let c = pick(n, a, b); &b[..c] }\n",
        "pub fn bad_mutated(text: &mut String, n: usize) -> &str { let c = text.floor_char_boundary(n); text.clear(); &text[..c] }\n",
        "mod other_mod { pub fn offset(s: &str, n: usize) -> usize { s.floor_char_boundary(n) } }\n",
        "pub fn offset(_s: &str, n: usize) -> usize { n }\n",
        "pub fn bad_shadow_mod_fn(s: &str, n: usize) -> &str { let c = offset(s, n); &s[..c] }\n",
        "pub fn mut_after_branch(s: &str, n: usize) -> usize { let mut c = s.floor_char_boundary(n); if n > 0 { c += 1; } c }\n",
        "pub fn bad_mut_after_branch(s: &str, n: usize) -> &str { let c = mut_after_branch(s, n); &s[..c] }\n",
        "pub trait MyExt { fn bad(&self, other: &str, n: usize) -> usize; }\n",
        "impl MyExt for str { fn bad(&self, other: &str, n: usize) -> usize { other.floor_char_boundary(n) } }\n",
        "pub fn bad_ufcs(s: &str, other: &str, n: usize) -> &str { let c = MyExt::bad(s, other, n); &s[..c] }\n",
        "pub fn rebound_param(mut s: &str, other: &str, n: usize) -> usize { s = other; s.floor_char_boundary(n) }\n",
        "pub fn bad_rebound(s: &str, other: &str, n: usize) -> &str { let c = rebound_param(s, other, n); &s[..c] }\n",
        "pub fn tuple_shadow(s: &str, n: usize) -> usize { let x = s.floor_char_boundary(n); let (x, _) = (n, 0); x }\n",
        "pub fn bad_tuple_shadow(s: &str, n: usize) -> &str { let c = tuple_shadow(s, n); &s[..c] }\n",
        "pub fn bitor_mut(s: &str, n: usize) -> usize { let mut x = s.floor_char_boundary(n); x |= 1; x }\n",
        "pub fn bad_bitor_mut(s: &str, n: usize) -> &str { let c = bitor_mut(s, n); &s[..c] }\n",
        "pub fn if_opts_leak(s: &str, cond: bool, bad: Option<usize>) -> Option<usize> { let o = bad; if cond { let o = s.find('x'); o } else { o } }\n",
        "pub fn bad_if_opts_leak(s: &str, cond: bool, bad: Option<usize>) -> &str { let c = if_opts_leak(s, cond, bad).unwrap_or(0); &s[..c] }\n",
        "pub fn sneaky_diverge(mut s: &str, other: &str, cond: bool, n: usize) -> usize { if cond { s = other; return s.floor_char_boundary(n); } 0 }\n",
        "pub fn bad_sneaky_diverge(s: &str, other: &str, cond: bool, n: usize) -> &str { let c = sneaky_diverge(s, other, cond, n); &s[..c] }\n",
    );
    let tmp = make_temp_crate("v64_utf8_ast", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let lines: Vec<usize> = res
        .report
        .signals
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-UTF8-SLICE-001")
        .map(|s| s.line)
        .collect();
    assert_eq!(
        lines,
        vec![9, 10, 13, 15, 18, 19, 22, 24, 27, 29, 31, 33, 35, 37],
        "unexpected utf8 findings lines: {lines:?}"
    );
}

#[test]
fn v64_err_swallow_respects_workspace_non_result_methods() {
    let src = concat!(
        "pub mod a;\n",
        "pub mod ext_use;\n",
        "pub struct Presenter;\n",
        "impl Presenter {\n",
        "    pub fn present_scene_damaged(&mut self) -> Option<usize> { Some(1) }\n",
        "    pub fn poll(&mut self) -> bool { false }\n",
        "    pub fn present_scene_result(&mut self) -> Result<(), ()> { Ok(()) }\n",
        "}\n",
        "pub struct Buf;\n",
        "impl Buf { pub fn new() -> Buf { Buf } pub fn write_all(&mut self) {} pub fn try_send(&self, _: i32) {} pub fn open_file() -> File { File } }\n",
        "pub struct File;\n",
        "impl File { pub fn write_all(&mut self) -> Result<(), ()> { Ok(()) } }\n",
        "pub struct ManagedWindow { presenter: Option<Presenter> }\n",
        "impl ManagedWindow {\n",
        "    pub fn draw(&mut self) {\n",
        "        let presenter = &mut self.presenter;\n",
        "        if let Some(p) = presenter { let _ = p.present_scene_damaged(); }\n",
        "    }\n",
        "}\n",
        "pub fn run(p: &mut Presenter, b: &mut Buf, f: &mut File, items: Vec<other_crate::Sender>) {\n",
        "    let _ = p.present_scene_damaged();\n",
        "    let _ = p.poll();\n",
        "    let _ = p.present_scene_result();\n",
        "    let _ = b.write_all();\n",
        "    let _ = f.write_all();\n",
        "    let mut f2 = Buf::open_file();\n",
        "    let _ = f2.write_all();\n",
        "    let x = Buf::new();\n",
        "    for x in items { let _ = x.try_send(1); }\n",
        "    let _ = x.try_send(1);\n",
        "}\n",
    );
    let tmp = make_temp_crate(
        "v64_err_swallow",
        &[
            ("src/lib.rs", src),
            (
                "src/a.rs",
                "pub struct Writer;\nimpl Writer { pub fn write_all(&mut self) {} }\n",
            ),
            (
                "src/ext_use.rs",
                "pub fn ext_writer(w: &mut other_crate::Writer) { let _ = w.write_all(); }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let mut hits: Vec<(String, String)> = res
        .report
        .signals
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-ERR-SWALLOW-001")
        .map(|s| (s.file, s.detail))
        .collect();
    hits.sort();
    assert_eq!(
        hits,
        vec![
            ("src/ext_use.rs".to_owned(), ".write_all()".to_owned()),
            (
                "src/lib.rs".to_owned(),
                ".present_scene_result()".to_owned()
            ),
            ("src/lib.rs".to_owned(), ".try_send()".to_owned()),
            ("src/lib.rs".to_owned(), ".write_all()".to_owned()),
            ("src/lib.rs".to_owned(), ".write_all()".to_owned()),
        ],
        "hits={hits:?}"
    );
}

#[test]
fn v64_tuple_smuggle_ignores_fixed_array_element_expansion() {
    let src = concat!(
        "pub fn solve_channel(raw: [(f32, f32); 3], target: [f32; 3], inv_det: f32) -> [f32; 3] {\n",
        "    [raw[0].0 + target[0] + inv_det, 0.0, 0.0]\n",
        "}\n",
        "pub fn bad_bools(flags: [bool; 3]) -> bool { flags[0] }\n",
        "pub fn bad_wide_arr(x: [(i32, i32, i32, i32); 1]) -> i32 { x[0].0 }\n",
        "pub fn bad_bool_tup_arr(x: [(bool, bool); 1]) -> bool { x[0].0 }\n",
        "pub fn ok_single_bool(x: [bool; 1]) -> bool { x[0] }\n",
    );
    let tmp = make_temp_crate("v64_tuple_arr", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let hits: Vec<String> = res
        .report
        .hygiene
        .into_iter()
        .filter(|h| h.kind == "HYG-TUPLE-SMUGGLE-001")
        .map(|h| h.symbol)
        .collect();
    assert!(
        !hits.iter().any(|s| s.contains("solve_channel")),
        "solve_channel false positive: {hits:?}"
    );
    assert!(
        !hits.iter().any(|s| s.contains("ok_single_bool")),
        "ok_single_bool false positive: {hits:?}"
    );
    assert!(
        hits.iter().any(|s| s.contains("bad_bools")),
        "expected bad_bools bool array hit: {hits:?}"
    );
    assert!(
        hits.iter().any(|s| s.contains("bad_wide_arr")),
        "expected bad_wide_arr hit: {hits:?}"
    );
    assert!(
        hits.iter().any(|s| s.contains("bad_bool_tup_arr")),
        "expected bad_bool_tup_arr hit: {hits:?}"
    );
}

#[test]
fn v64_zero_config_platform_shell_sans_io_alias_and_info_severity() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"pure_core\", \"gui_shell\"]\nresolver = \"2\"\n",
    );
    write_file(
        tmp.path(),
        "pure_core/Cargo.toml",
        "[package]\nname = \"pure_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "pure_core/src/lib.rs",
        "use std::fs as f;\npub fn read_it(p: &str) -> std::io::Result<String> { f::read_to_string(p) }\n",
    );
    write_file(
        tmp.path(),
        "gui_shell/Cargo.toml",
        "[package]\nname = \"gui_shell\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nwinit = { path = \"../fake_winit\" }\n",
    );
    write_file(
        tmp.path(),
        "fake_winit/Cargo.toml",
        "[package]\nname = \"winit\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(tmp.path(), "fake_winit/src/lib.rs", "pub struct Window;\n");
    write_file(
        tmp.path(),
        "gui_shell/src/lib.rs",
        "pub fn log_err() { eprintln!(\"shell log\"); }\n",
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    let io_sigs: Vec<_> = sigs
        .iter()
        .filter(|s| s.rule_id == "ARCH-SANS-IO-002")
        .collect();
    assert!(
        io_sigs
            .iter()
            .any(|s| s.file == "pure_core/src/lib.rs"
                && s.severity == archgate::policy::Severity::Info),
        "expected Info ARCH-SANS-IO-002 on aliased std::fs in pure_core: {io_sigs:?}"
    );
    assert!(
        !io_sigs.iter().any(|s| s.file == "gui_shell/src/lib.rs"),
        "winit shell must skip ARCH-SANS-IO-002: {io_sigs:?}"
    );
}

#[test]
fn v64_zero_config_shotgun_is_info_and_non_blocking() {
    let repo = make_temp_crate(
        "v64_shotgun_zero_cfg",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\n"),
            ("src/a.rs", "pub fn hot_a() -> i32 {\n    1\n}\n"),
            ("src/b.rs", "pub fn hot_b() -> i32 {\n    1\n}\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);

    for n in 2..=4 {
        write_file(
            repo.path(),
            "src/a.rs",
            &format!("pub fn hot_a() -> i32 {{\n    {n}\n}}\n"),
        );
        write_file(
            repo.path(),
            "src/b.rs",
            &format!("pub fn hot_b() -> i32 {{\n    {n}\n}}\n"),
        );
        run_git(repo.path(), &["add", "src/a.rs", "src/b.rs"]);
        run_git(repo.path(), &["commit", "-m", &format!("ab{n}")]);
    }

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let zero_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(zero_res.exit_code, 0, "zero_res={:?}", zero_res.report);
    assert_eq!(zero_res.report.status, "issues");
    let zero_hidden = zero_res
        .report
        .shotgun
        .iter()
        .find(|s| s.rule_id == "SHOTGUN-HIDDEN")
        .expect("expected SHOTGUN-HIDDEN in ZeroConfig");
    assert_eq!(zero_hidden.severity, archgate::policy::Severity::Info);

    write_file(
        repo.path(),
        "boundaries.toml",
        "[[zones]]\nname = \"app\"\nprofile = \"application\"\nmodules = [\"a\", \"b\"]\nallow_intra_zone = true\n",
    );
    let explicit_paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let explicit_res = run_audit(
        &explicit_paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        explicit_res.exit_code, 1,
        "explicit_res={:?}",
        explicit_res.report
    );
    let explicit_hidden = explicit_res
        .report
        .shotgun
        .iter()
        .find(|s| s.rule_id == "SHOTGUN-HIDDEN")
        .expect("expected SHOTGUN-HIDDEN in ExplicitConfig");
    assert_eq!(
        explicit_hidden.severity,
        archgate::policy::Severity::Warning
    );
}

#[test]
fn v65_p1_struct_smell_order_independent_and_pub_crate_sprawl() {
    let mut files: Vec<(String, String)> = Vec::new();
    let mut mods = (0..10)
        .map(|i| format!("pub mod m{i:02};"))
        .collect::<Vec<_>>()
        .join("\n");
    for i in 0..10 {
        files.push((
            format!("src/m{i:02}.rs"),
            format!("pub fn f{i}() -> i32 {{ {i} }}\n"),
        ));
    }
    mods.push_str("\npub mod a_methods;\npub mod b_methods;\npub mod z_host;\n");
    files.push(("src/lib.rs".to_owned(), mods));
    let a_body = (0..16)
        .map(|i| format!("    pub(crate) fn set_a_{i}(&mut self, v: i32) {{ self.f{i} = v; }}"))
        .collect::<Vec<_>>()
        .join("\n");
    let a_impl = format!("use crate::z_host::Host;\nimpl Host {{\n{a_body}\n}}\n");
    let b_body = (0..16)
        .map(|i| format!("    pub(crate) fn set_b_{i}(&mut self, v: i32) {{ self.g{i} = v; }}"))
        .collect::<Vec<_>>()
        .join("\n");
    let b_impl = format!("use crate::z_host::Host;\nimpl Host {{\n{b_body}\n}}\n");
    let host_fields = (0..16)
        .map(|i| format!("    pub(crate) f{i}: i32,\n    pub(crate) g{i}: i32,"))
        .collect::<Vec<_>>()
        .join("\n");
    let bag_fields = (0..12)
        .map(|i| format!("    pub(crate) p{i}: i32,"))
        .collect::<Vec<_>>()
        .join("\n");
    let z_host = format!(
        "pub(crate) struct Host {{\n{host_fields}\n}}\npub(crate) struct PlainBag {{\n{bag_fields}\n}}\n"
    );
    files.push(("src/a_methods.rs".to_owned(), a_impl));
    files.push(("src/b_methods.rs".to_owned(), b_impl));
    files.push(("src/z_host.rs".to_owned(), z_host));
    let file_slices: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let repo = make_temp_crate("v65_p1_struct_smell", &file_slices);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.as_deref().unwrap_or(&[]);
    assert!(
        signals.iter().any(|s| s.rule_id == "SIG-GOD-STRUCT-001"
            && s.file == "src/z_host.rs"
            && s.detail.starts_with("Host:")),
        "expected SIG-GOD-STRUCT-001 on Host: {signals:?}"
    );
    assert!(
        signals.iter().any(|s| s.rule_id == "SIG-ENCAP-LEAK-001"
            && s.file == "src/z_host.rs"
            && s.detail.starts_with("Host:")),
        "expected SIG-ENCAP-LEAK-001 sprawl on Host: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("PlainBag:")),
        "PlainBag with 0 mut methods must not trigger sprawl: {signals:?}"
    );
}

#[test]
fn v65_p2_dead_public_config_field_and_anti_fp() {
    let repo = make_temp_crate(
        "v65_p2_dead_config",
        &[(
            "src/lib.rs",
            r#"
#[derive(Clone, Copy, Debug)]
pub struct HostConfig {
    pub width: u32,
    pub height: u32,
    pub logged_field: u32,
    pub unused_cap: usize,
}
impl Default for HostConfig {
    fn default() -> Self {
        Self { width: 800, height: 600, logged_field: 1, unused_cap: 256 }
    }
}
pub struct FrameReport {
    pub drawn: u32,
    pub skipped: u32,
    pub never_read_report: u32,
}
pub struct WirePayload {
    pub id: u32,
    pub kind: u32,
    pub wire_unused: u32,
}
#[derive(Serialize)]
pub struct SerializedCfg {
    pub alpha: u32,
    pub beta: u32,
    pub gamma_unused: u32,
}
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDoc {
    #[prost(string, tag = "1")]
    pub p_a: String,
    #[prost(string, tag = "2")]
    pub p_b: String,
    #[prost(int32, tag = "3")]
    pub p_encoding_unused: i32,
}
pub struct ExternalEvent {
    pub ev_x: u32,
    pub ev_y: u32,
    pub ev_u1: u32,
    pub ev_u2: u32,
    pub ev_u3: u32,
}
pub struct Host {
    cfg: HostConfig,
}
impl Host {
    pub fn new(mut cfg: HostConfig) -> Self {
        cfg.unused_cap = 10;
        let _s = format!("{}", cfg.logged_field);
        Self { cfg }
    }
    pub fn area(&self) -> u32 {
        self.cfg.width * self.cfg.height
    }
    pub fn stats(&self) -> FrameReport {
        FrameReport { drawn: self.cfg.width, skipped: self.cfg.height, never_read_report: 0 }
    }
    pub fn encode(&self) -> WirePayload {
        WirePayload { id: self.cfg.width, kind: self.cfg.height, wire_unused: 0 }
    }
    pub fn use_wire(&self, s: SerializedCfg) -> u32 {
        s.alpha + s.beta
    }
    pub fn use_proto(&self, p: ProtoDoc) -> usize {
        p.p_a.len() + p.p_b.len()
    }
    pub fn dispatch_event(&self, ev: ExternalEvent) -> u32 {
        ev.ev_x + ev.ev_y
    }
}
"#,
        )],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let dead: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-DEAD-CONFIG-FIELD-001")
        .collect();
    assert_eq!(
        dead.len(),
        1,
        "expected only HostConfig.unused_cap: {dead:?}"
    );
    assert_eq!(dead[0].detail, "HostConfig.unused_cap");
}

#[test]
fn v65_p3_cross_site_enum_partial_destructure_and_anti_fp() {
    let repo = make_temp_crate(
        "v65_p3_enum_partial",
        &[
            (
                "src/lib.rs",
                r"
pub mod native;
pub mod web;
pub mod bounds;
pub enum Command {
    FillRect { rect: u32, color: u32 },
    DrawImage { source: u32, src_rect: u32, dst_rect: u32, alpha: u32 },
    PopClip,
}
",
            ),
            (
                "src/native.rs",
                r"
use crate::Command;
pub fn render_native(cmd: &Command) -> u32 {
    match cmd {
        Command::FillRect { rect, color } => rect + color,
        Command::DrawImage { source, src_rect, dst_rect, alpha } => source + src_rect + dst_rect + alpha,
        Command::PopClip => 0,
    }
}
",
            ),
            (
                "src/web.rs",
                r"
use crate::Command as C;
pub fn render_web(cmd: &C) -> u32 {
    match cmd {
        C::FillRect { .. } => 1,
        C::DrawImage { source, dst_rect, alpha, .. } => source + dst_rect + alpha,
        C::PopClip => 0,
    }
}
",
            ),
            (
                "src/bounds.rs",
                r"
use crate::Command;
pub fn cmd_bounds(cmd: &Command) -> u32 {
    match cmd {
        Command::DrawImage { dst_rect, .. } => *dst_rect,
        Command::FillRect { rect, .. } => *rect,
        Command::PopClip => 0,
    }
}
pub fn cmd_explicit_ignore(cmd: &Command) -> u32 {
    match cmd {
        Command::DrawImage { source, src_rect: _, dst_rect, alpha } => source + dst_rect + alpha,
        Command::FillRect { rect, color } => rect + color,
        Command::PopClip => 0,
    }
}
pub fn cmd_accessor_method(cmd: &Command) -> u32 {
    let base = match cmd {
        Command::DrawImage { source, dst_rect, alpha, .. } => source + dst_rect + alpha,
        Command::FillRect { rect, color } => rect + color,
        Command::PopClip => 0,
    };
    base + cmd.src_rect()
}
pub fn cmd_self_rename_alias(cmd: &Command) -> u32 {
    use crate::Command::{self as C2};
    match cmd {
        C2::FillRect { .. } => 1,
        C2::DrawImage { source, dst_rect, alpha, .. } => source + dst_rect + alpha,
        C2::PopClip => 0,
    }
}
",
            ),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let mut hits: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-PARTIAL-DESTRUCTURE-001")
        .collect();
    hits.sort_by_key(|s| (s.file.as_str(), s.line));
    assert_eq!(
        hits.len(),
        2,
        "expected web.rs + self-rename alias DrawImage only: {hits:?}"
    );
    assert_eq!(hits[0].file, "src/bounds.rs");
    assert!(
        hits[0].detail.contains("src_rect"),
        "detail={}",
        hits[0].detail
    );
    assert_eq!(hits[1].file, "src/web.rs");
    assert!(
        hits[1].detail.contains("src_rect"),
        "detail={}",
        hits[1].detail
    );
}

#[test]
fn v65_p4_hollow_inherent_method_and_anti_fp() {
    let repo = make_temp_crate(
        "v65_p4_hollow_method",
        &[(
            "src/lib.rs",
            r#"
pub struct Router {
    pub scale: f32,
}
pub trait SomeTrait {
    fn trait_zero(&self) -> f32;
}
impl SomeTrait for Router {
    fn trait_zero(&self) -> f32 { 0.0 }
}
impl Router {
    fn origin(&self) -> (f32, f32) { (0.0, 0.0) }
    pub(crate) fn map_pt(&self, x: f32, y: f32) -> Option<(f32, f32)> { Some((x, y)) }
    pub fn api_default(&self) -> (f32, f32) { (0.0, 0.0) }
    #[cfg(not(target_os = "macos"))]
    fn platform_zero(&self) -> f32 { 0.0 }
    fn compute(&self, x: f32) -> f32 { x + 1.0 }
    fn uses_self(&self) -> f32 { self.scale }
}
"#,
        )],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let mut hits: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-HOLLOW-METHOD-001")
        .map(|s| s.detail.as_str())
        .collect();
    hits.sort_unstable();
    assert_eq!(hits, vec!["Router::map_pt", "Router::origin"]);
}

#[test]
fn v65_r2_dead_config_typed_reads_cross_crate_and_exact_attrs() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/cfg\", \"crates/engine\"]\nresolver = \"2\"\n",
    );
    write_file(
        dir.path(),
        "crates/cfg/Cargo.toml",
        "[package]\nname = \"cfg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        dir.path(),
        "crates/engine/Cargo.toml",
        "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncfg = { path = \"../cfg\" }\n",
    );
    write_file(
        dir.path(),
        "crates/cfg/src/lib.rs",
        r#"
pub mod a {
    pub struct DupCfg { pub a1: u32, pub a2: u32, pub a_dead: u32 }
    pub fn use_a(c: DupCfg) -> u32 { c.a1 + c.a2 }
}
pub mod b {
    pub struct DupCfg { pub b1: u32, pub b2: u32, pub b_dead: u32 }
    pub fn make_b() -> DupCfg { DupCfg { b1: 1, b2: 2, b_dead: 3 } }
}
pub struct EngineConfig { pub width: u32, pub height: u32, pub timeout_ms: u32 }
pub struct UnusedCfg { pub id: u32, pub name: u32, pub dead_unused: u32 }
pub struct User { pub id: u32, pub name: u32 }
#[derive(MyCustomParser)]
pub struct CustomParserCfg { pub c1: u32, pub c2: u32, pub c_dead: u32 }
#[doc(alias = "hidden")]
pub struct AliasDocCfg { pub d1: u32, pub d2: u32, pub d_dead: u32 }
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct FeatureWireCfg { pub w1: u32, pub w2: u32, pub w_unused: u32 }
pub fn consume_same(
    _u: UnusedCfg,
    user: User,
    p: CustomParserCfg,
    a: AliasDocCfg,
    w: FeatureWireCfg,
) -> u32 {
    user.id + user.name + p.c1 + p.c2 + a.d1 + a.d2 + w.w1 + w.w2
}
"#,
    );
    write_file(
        dir.path(),
        "crates/engine/src/lib.rs",
        r"
use cfg::EngineConfig;
pub struct HttpClient { pub timeout_ms: u32 }
pub fn run(c: EngineConfig, client: HttpClient) -> u32 {
    c.width + c.height + client.timeout_ms
}
",
    );
    let paths = WorkspacePaths::new(dir.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let mut dead: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-DEAD-CONFIG-FIELD-001")
        .map(|s| s.detail.as_str())
        .collect();
    dead.sort_unstable();
    assert_eq!(
        dead,
        vec![
            "AliasDocCfg.d_dead",
            "CustomParserCfg.c_dead",
            "DupCfg.a_dead",
            "EngineConfig.timeout_ms",
        ],
        "unexpected dead config fields: {dead:?}"
    );
}

#[test]
fn v65_r2_enum_partial_scoping_shadowing_and_same_file_peers() {
    let repo = make_temp_crate(
        "v65_r2_enum_scope",
        &[
            (
                "src/lib.rs",
                r"
pub mod same_file;
pub mod scoped_alias;
pub enum Cmd {
    Draw { a: u32, b: u32, c: u32 },
    Noop,
}
pub enum Other {
    Draw { a: u32, b: u32, c: u32 },
    Idle,
}
",
            ),
            (
                "src/same_file.rs",
                r"
use crate::Cmd;
pub fn render_full(cmd: &Cmd) -> u32 {
    match cmd {
        Cmd::Draw { a, b, c } => a + b + c,
        Cmd::Noop => 0,
    }
}
pub fn render_cross_arm_masked(cmd: &Cmd) -> u32 {
    match cmd {
        Cmd::Draw { a, b, .. } => a + b,
        Cmd::Noop => cmd.c(),
    }
}
pub fn render_shadowed_post(cmd: &Cmd, other: &Cmd) -> u32 {
    let v = match cmd {
        Cmd::Draw { a, b, .. } => a + b,
        Cmd::Noop => 0,
    };
    let cmd = other;
    v + cmd.c()
}
",
            ),
            (
                "src/scoped_alias.rs",
                r"
pub mod mod_a {
    use crate::Cmd as C;
    pub fn full_a(c: &C) -> u32 {
        match c { C::Draw { a, b, c } => a + b + c, C::Noop => 0 }
    }
}
pub mod mod_b {
    use crate::Other as C;
    pub fn partial_b(c: &C) -> u32 {
        match c { C::Draw { a, b, .. } => a + b, C::Idle => 0 }
    }
}
pub mod lower_prefix {
    pub struct Draw { pub a: u32, pub b: u32, pub c: u32 }
    pub mod sub {
        pub fn f(d: &super::Draw) -> u32 {
            match d { super::Draw { a, b, .. } => a + b }
        }
    }
}
",
            ),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let mut hits: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-PARTIAL-DESTRUCTURE-001")
        .map(|s| (s.file.as_str(), s.detail.as_str()))
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        vec![
            ("src/same_file.rs", "Cmd::Draw missing c"),
            ("src/same_file.rs", "Cmd::Draw missing c"),
        ],
        "expected exactly the 2 same_file.rs Cmd::Draw omissions: {hits:?}"
    );
}

#[test]
fn v65_r2_struct_smell_and_hollow_method_mod_isolation() {
    let repo = make_temp_crate(
        "v65_r2_mod_iso",
        &[
            (
                "src/lib.rs",
                r"
pub mod a;
pub mod b;
#[cfg(unix)]
pub mod platform_stub;
",
            ),
            (
                "src/a.rs",
                r"
pub struct State { pub x: i32 }
impl State {
    fn origin(&self) -> (f32, f32) { (0.0, 0.0) }
    fn mixed(&mut self, v: f32) -> Option<(f32, f32)> { Some((v, 0.0)) }
}
pub struct Host {
    pub f0: i32, pub f1: i32, pub f2: i32, pub f3: i32, pub f4: i32,
    pub f5: i32, pub f6: i32, pub f7: i32, pub f8: i32, pub f9: i32,
}
impl Host {
    fn m0(&mut self) { self.f0 = 1; }
    fn m1(&mut self) { self.f0 = 2; }
}
",
            ),
            (
                "src/b.rs",
                r"
pub struct State { pub y: i32 }
impl State {
    fn origin(&self) -> (f32, f32) { (0.0, 0.0) }
}
pub struct Host { pub f1: i32 }
impl Host {
    fn n0(&mut self) { self.f1 = 1; }
}
",
            ),
            (
                "src/platform_stub.rs",
                r"
pub struct Stub;
impl Stub {
    fn zero(&self) -> f32 { 0.0 }
}
",
            ),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.as_deref().unwrap_or(&[]);
    let mut hollow: Vec<_> = signals
        .iter()
        .filter(|s| s.rule_id == "SIG-HOLLOW-METHOD-001")
        .map(|s| {
            (
                s.file.as_str(),
                s.detail.as_str(),
                s.message.contains("&mut self"),
            )
        })
        .collect();
    hollow.sort_unstable();
    assert_eq!(
        hollow,
        vec![
            ("src/a.rs", "State::mixed", true),
            ("src/a.rs", "State::origin", false),
            ("src/b.rs", "State::origin", false),
        ],
        "expected isolated hollow hits and no cfg-mod FP: {hollow:?}"
    );
    assert!(
        !signals.iter().any(|s| s.rule_id == "SIG-GOD-STRUCT-001"),
        "mod a::Host and mod b::Host must not merge into a god struct: {signals:?}"
    );
}

#[test]
fn v65_r3_child_reexport_transitive_output_and_repr_c() {
    use std::fmt::Write as _;

    let mut files = vec![
        (
            "src/lib.rs".to_owned(),
            r"
pub mod window_loop;
pub mod output;
pub mod gpu;
pub mod m0; pub mod m1; pub mod m2; pub mod m3; pub mod m4;
pub mod m5; pub mod m6; pub mod m7; pub mod m8;
"
            .to_owned(),
        ),
        (
            "src/window_loop.rs".to_owned(),
            r"
pub mod host;
pub(crate) use host::Host;
impl Host {
    pub fn touch_b(&mut self) { self.f1 = 2; }
}
"
            .to_owned(),
        ),
        (
            "src/window_loop/host.rs".to_owned(),
            r"
pub struct Host {
    pub f0: i32, pub f1: i32, pub f2: i32, pub f3: i32, pub f4: i32,
    pub f5: i32, pub f6: i32, pub f7: i32, pub f8: i32, pub f9: i32,
}
impl Host {
    pub fn touch_a(&mut self) { self.f0 = 1; }
}
"
            .to_owned(),
        ),
        (
            "src/output.rs".to_owned(),
            r"
pub enum OutStatus { Loaded(OuterOut), Empty }
pub struct OuterOut { pub docs: Vec<InnerOut> }
pub struct InnerOut { pub a: i32, pub b: i32, pub unused_meta: i32 }
pub fn load() -> Result<OutStatus, ()> { Err(()) }
pub fn inspect_inner(d: &InnerOut) -> i32 { d.a + d.b }

pub struct CbEvent { pub x: f32, pub y: f32, pub extra_dx: f32 }
pub struct CbEvent2 { pub p: f32, pub q: f32, pub extra_dy: f32 }
pub struct CbWrap(pub std::rc::Rc<dyn Fn(CbEvent2)>);
pub fn on_ev(cb: impl Fn(CbEvent)) { let _ = cb; }
pub fn read_cb1(e: &CbEvent) -> f32 { e.x + e.y }
pub fn read_cb2(e: &CbEvent2) -> f32 { e.p + e.q }

pub struct InputCfg { pub w: usize, pub h: usize, pub dead_cap: usize }
pub fn apply(c: InputCfg) -> usize { c.w + c.h }
"
            .to_owned(),
        ),
        (
            "src/gpu.rs".to_owned(),
            r"
#[repr(C)]
pub struct GpuQuad {
    pub a0: f32, pub a1: f32, pub a2: f32, pub a3: f32, pub a4: f32,
    pub a5: f32, pub a6: f32, pub a7: f32, pub a8: f32, pub a9: f32,
    pub a10: f32, pub a11: f32, pub a12: f32, pub a13: f32,
}
impl GpuQuad {
    pub fn m1(&mut self) { self.a0 = 1.0; }
    pub fn m2(&mut self) { self.a0 = 2.0; }
    pub fn m3(&mut self) { self.a0 = 3.0; }
}
"
            .to_owned(),
        ),
    ];
    for i in 0..9 {
        let mut src = String::new();
        writeln!(src, "pub fn f_{i}() -> usize {{ {i} }}").unwrap();
        files.push((format!("src/m{i}.rs"), src));
    }
    let file_refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let repo = make_temp_crate("v65_r3_fixes", &file_refs);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.as_deref().unwrap_or(&[]);
    let host_god = signals
        .iter()
        .find(|s| s.rule_id == "SIG-GOD-STRUCT-001" && s.file == "src/window_loop/host.rs");
    assert!(
        host_god.is_some_and(|s| s.detail == "Host:10f/2m" && s.message.contains("2 disjoint")),
        "expected child-reexport impl merge on Host: {signals:?}"
    );
    let dead_cfg: Vec<_> = signals
        .iter()
        .filter(|s| s.rule_id == "SIG-DEAD-CONFIG-FIELD-001")
        .map(|s| s.detail.as_str())
        .collect();
    assert_eq!(
        dead_cfg,
        vec!["InputCfg.dead_cap"],
        "expected only InputCfg.dead_cap (transitive output & callbacks exempt): {dead_cfg:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|s| { s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("GpuQuad:") }),
        "expected #[repr(C)] GpuQuad to be exempt from SIG-ENCAP-LEAK-001: {signals:?}"
    );
}

#[test]
fn v65_r4_adversarial_round2_counterexamples() {
    use std::fmt::Write as _;

    let tmp = TempDir::new().unwrap();
    let cfg_src = tmp.path().join("crates/cfg/src");
    let app_src = tmp.path().join("crates/app/src");
    std::fs::create_dir_all(&cfg_src).unwrap();
    std::fs::create_dir_all(&app_src).unwrap();
    let files: [(&str, &str); 11] = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/cfg\", \"crates/app\"]\nresolver = \"2\"\n",
        ),
        (
            "crates/cfg/Cargo.toml",
            "[package]\nname = \"cfg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/cfg/src/lib.rs",
            "pub struct Config { pub a: u32, pub b: u32, pub dead: u32 }\npub fn use_cfg(c: Config) -> u32 { c.a + c.b }\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/app/src/lib.rs",
            "pub mod cfg;\npub mod inline_iso;\npub mod callbacks;\npub mod attrs;\npub mod self_ty;\npub mod shadowing;\npub mod gated;\npub mod m0; pub mod m1; pub mod m2; pub mod m3; pub mod m4; pub mod m5;\npub fn run(c: cfg::Config) -> u32 { c.a + c.b + c.dead }\n",
        ),
        (
            "crates/app/src/cfg.rs",
            "pub struct Config { pub a: u32, pub b: u32, pub dead: u32 }\n",
        ),
        (
            "crates/app/src/inline_iso.rs",
            "pub mod a { pub struct IsoCfg { pub x: u32, pub y: u32, pub z: u32 } }\nuse crate::inline_iso::a::IsoCfg;\npub mod b {\n    pub struct IsoCfg { pub x: u32, pub y: u32, pub z: u32 }\n    pub fn use_b(c: IsoCfg) -> u32 { c.x + c.y }\n}\npub fn touch_a(c: IsoCfg) -> u32 { c.x + c.y + c.z }\n",
        ),
        (
            "crates/app/src/callbacks.rs",
            "pub struct CbRef { pub x: u32, pub y: u32, pub extra: u32 }\npub struct CbMut { pub x: u32, pub y: u32, pub extra: u32 }\npub struct CbFnPtr { pub x: u32, pub y: u32, pub extra: u32 }\npub struct CbGen { pub x: u32, pub y: u32, pub extra: u32 }\npub struct CbWhere { pub x: u32, pub y: u32, pub extra: u32 }\npub fn on_ref(f: impl Fn(&CbRef)) { let _ = f; }\npub fn on_mut(f: Box<dyn FnMut(&mut CbMut)>) { let _ = f; }\npub fn on_ptr(f: extern \"C\" fn(&CbFnPtr)) { let _ = f; }\npub fn on_gen<F: Fn(&CbGen)>(f: F) { let _ = f; }\npub fn on_where<F>(f: F) where F: Fn(&CbWhere) { let _ = f; }\npub fn r1(e: &CbRef) -> u32 { e.x + e.y }\npub fn r2(e: &CbMut) -> u32 { e.x + e.y }\npub fn r3(e: &CbFnPtr) -> u32 { e.x + e.y }\npub fn r4(e: &CbGen) -> u32 { e.x + e.y }\npub fn r5(e: &CbWhere) -> u32 { e.x + e.y }\n",
        ),
        (
            "crates/app/src/attrs.rs",
            "#[repr(align(16), C)]\npub struct AlignedGpu { pub a0: f32, pub a1: f32, pub a2: f32, pub a3: f32, pub a4: f32, pub a5: f32, pub a6: f32, pub a7: f32, pub a8: f32, pub a9: f32, pub a10: f32, pub a11: f32, pub a12: f32, pub a13: f32 }\nimpl AlignedGpu { pub fn m1(&mut self) { self.a0 = 1.0; } pub fn m2(&mut self) { self.a0 = 2.0; } pub fn m3(&mut self) { self.a0 = 3.0; } }\n#[doc(alias(\"old\"), hidden)]\npub struct HiddenCfg { pub x: u32, pub y: u32, pub dead: u32 }\npub fn use_hidden(h: HiddenCfg) -> u32 { h.x + h.y }\n",
        ),
        (
            "crates/app/src/self_ty.rs",
            "pub struct HostCfg { pub a: u32, pub b: u32, pub c: u32 }\nimpl HostCfg { pub fn apply(&self, other: &Self) -> u32 { self.a + self.b + other.c } }\npub fn use_host(h: HostCfg) -> u32 { h.a + h.b }\npub enum Cmd { Draw { a: u32, b: u32, c: u32 }, Noop }\nimpl Cmd { pub fn c(&self) -> u32 { 0 } pub fn run_self(&self) -> u32 { match self { Self::Draw { a, b, .. } => a + b, Self::Noop => 0 } } }\npub fn peer_draw(cmd: Cmd) -> u32 { match cmd { Cmd::Draw { a, b, c } => a + b + c, Cmd::Noop => 0 } }\n",
        ),
        (
            "crates/app/src/shadowing.rs",
            "use crate::self_ty::Cmd;\npub struct EngineCfg { pub w: u32, pub h: u32, pub dead_ms: u32 }\npub struct Client { pub dead_ms: u32 }\npub fn use_eng(e: EngineCfg, clients: Vec<Client>, opt: Option<Client>) -> u32 { let mut s = e.w + e.h; for e in clients { s += e.dead_ms; } if let Some(e) = opt { s += e.dead_ms; } s }\npub fn rebound_match(cmd: Cmd, other: Cmd) -> u32 { let cmd = match cmd { Cmd::Draw { a, b, .. } => { let _ = (a, b); other } Cmd::Noop => other }; cmd.c() }\n",
        ),
    ];
    for (rel, body) in files {
        std::fs::write(tmp.path().join(rel), body).unwrap();
    }
    std::fs::write(
        app_src.join("gated.rs"),
        "#![cfg(unix)]\npub struct UnixCfg { pub a: u32, pub b: u32, pub dead: u32 }\npub fn use_unix(c: UnixCfg) -> u32 { c.a + c.b }\nimpl UnixCfg { fn zero(&self) -> u32 { 0 } }\n",
    )
    .unwrap();
    for i in 0..6 {
        let mut src = String::new();
        writeln!(src, "pub fn f_{i}() -> usize {{ {i} }}").unwrap();
        std::fs::write(app_src.join(format!("m{i}.rs")), src).unwrap();
    }
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let signals = res.report.signals.as_deref().unwrap_or(&[]);
    let mut dead_cfg: Vec<_> = signals
        .iter()
        .filter(|s| s.rule_id == "SIG-DEAD-CONFIG-FIELD-001")
        .map(|s| (s.file.as_str(), s.line, s.detail.as_str()))
        .collect();
    dead_cfg.sort_unstable();
    assert_eq!(
        dead_cfg,
        vec![
            ("crates/app/src/inline_iso.rs", 4, "IsoCfg.z"),
            ("crates/app/src/shadowing.rs", 2, "EngineCfg.dead_ms"),
            ("crates/cfg/src/lib.rs", 1, "Config.dead"),
        ],
        "unexpected SIG-DEAD-CONFIG-FIELD-001 hits: {dead_cfg:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("AlignedGpu:")),
        "expected #[repr(align(16), C)] AlignedGpu exempt: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|s| s.rule_id == "SIG-HOLLOW-METHOD-001" && s.file.ends_with("gated.rs")),
        "expected #![cfg(unix)] file exempt from hollow method: {signals:?}"
    );
    let mut part: Vec<_> = signals
        .iter()
        .filter(|s| s.rule_id == "SIG-PARTIAL-DESTRUCTURE-001")
        .map(|s| (s.file.as_str(), s.detail.as_str()))
        .collect();
    part.sort_unstable();
    assert_eq!(
        part,
        vec![
            ("crates/app/src/self_ty.rs", "Cmd::Draw missing c"),
            ("crates/app/src/shadowing.rs", "Cmd::Draw missing c"),
        ],
        "expected Self::Draw and rebound match Cmd::Draw omissions: {part:?}"
    );
}

#[test]
fn v67_precision_single_field_facade_passive_record_and_wrapper_adapter() {
    use std::fmt::Write as _;

    let mut facade_methods = String::new();
    let mut wide_methods = String::new();
    for i in 0..32 {
        writeln!(
            facade_methods,
            "    pub fn op_{i}(&mut self) {{ self.inner += {i}; }}"
        )
        .unwrap();
        writeln!(
            wide_methods,
            "    pub fn op_{i}(&mut self) {{ self.a += {i}; self.b += 1; }}"
        )
        .unwrap();
    }
    let mut files = vec![
        (
            "src/lib.rs".to_owned(),
            "pub mod facade;\npub mod records;\npub mod session;\npub mod p1;\npub mod p2;\npub mod p3;\n".to_owned(),
        ),
        (
            "src/facade.rs".to_owned(),
            format!(
                "pub struct Handle {{ inner: i32 }}\nimpl Handle {{\n{facade_methods}}}\npub struct Wide {{ a: i32, b: i32 }}\nimpl Wide {{\n{wide_methods}}}\n"
            ),
        ),
        (
            "src/records.rs".to_owned(),
            concat!(
                "use std::collections::HashMap;\n",
                "pub(crate) struct MountData { pub(crate) meta: HashMap<u32, u32>, pub(crate) list: Vec<u32> }\n",
                "pub(crate) struct WorkbenchOutput { pub(crate) meta: HashMap<u32, u32> }\n",
                "pub(crate) struct StatefulBox { pub(crate) meta: HashMap<u32, u32>, secret: u32 }\n",
                "impl StatefulBox { pub(crate) fn bump(&mut self) { self.secret += 1; } }\n",
            )
            .to_owned(),
        ),
        (
            "src/session.rs".to_owned(),
            concat!(
                "pub struct Inner;\n",
                "impl Inner {\n",
                "    pub fn app_mut(&mut self) -> i32 { 1 }\n",
                "    pub fn fb(&mut self) -> i32 { 2 }\n",
                "    pub fn save_png(&mut self, _p: impl AsRef<std::path::Path>) -> i32 { 3 }\n",
                "}\n",
                "pub struct HeadlessSession { inner: Inner, elapsed: u64 }\n",
                "impl HeadlessSession {\n",
                "    pub fn app_mut(&mut self) -> i32 { self.inner.app_mut() }\n",
                "    pub fn fb(&mut self) -> i32 { self.inner.fb() }\n",
                "    pub fn save_png(&mut self, p: impl AsRef<std::path::Path>) -> i32 { self.inner.save_png(p) }\n",
                "    pub fn step(&mut self, dt: u64) { self.elapsed += dt; }\n",
                "}\n",
            )
            .to_owned(),
        ),
    ];
    for p in ["p1", "p2", "p3"] {
        files.push((
            format!("src/{p}.rs"),
            "pub fn k() -> i32 { 1 }\n".to_owned(),
        ));
    }
    let file_entries: Vec<(&str, &str)> = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let repo = make_temp_crate("v67_facade_rec_wrap", &file_entries);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.as_deref().unwrap_or(&[]);
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-GOD-STRUCT-001" && s.detail.starts_with("Handle:")),
        "1-field facade Handle must be exempt: {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-GOD-STRUCT-001" && s.detail.starts_with("Wide:")),
        "2-field Wide must still trigger SIG-GOD-STRUCT-001: {sigs:?}"
    );
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("MountData.")),
        "passive all-exposed MountData must be exempt: {sigs:?}"
    );
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("WorkbenchOutput.")),
        "transfer suffix WorkbenchOutput must be exempt: {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-ENCAP-LEAK-001" && s.detail.starts_with("StatefulBox.")),
        "mixed-visibility StatefulBox must still trigger SIG-ENCAP-LEAK-001: {sigs:?}"
    );
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-SHALLOW-WRAPPER-001" && s.detail == "struct:HeadlessSession"),
        "stateful HeadlessSession with impl AsRef<Path> must be exempt: {sigs:?}"
    );
}

#[test]
fn v67_precision_over_slice_companion_assets_and_catalog_barrel() {
    let repo = make_temp_crate(
        "v67_over_slice",
        &[
            (
                "src/lib.rs",
                "pub mod widgets;\npub mod barrel;\npub mod sliced;\n",
            ),
            (
                "src/widgets.rs",
                "pub mod slider;\npub fn make() -> i32 { slider::VAL }\n",
            ),
            ("src/widgets/slider.rs", "pub const VAL: i32 = 1;\n"),
            ("src/widgets/slider.htmlx", "<div class=\"slider\"></div>\n"),
            (
                "src/barrel.rs",
                "pub mod w1;\npub mod w2;\npub mod w3;\npub mod w4;\npub use w1::W1;\npub use w2::W2;\npub use w3::W3;\npub use w4::W4;\n",
            ),
            ("src/barrel/w1.rs", "pub struct W1;\n"),
            ("src/barrel/w2.rs", "pub struct W2;\n"),
            ("src/barrel/w3.rs", "pub struct W3;\n"),
            ("src/barrel/w4.rs", "pub struct W4;\n"),
            (
                "src/sliced.rs",
                "mod detail;\npub fn run() -> i32 { detail::val() }\n",
            ),
            ("src/sliced/detail.rs", "pub(super) fn val() -> i32 { 7 }\n"),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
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
    let hyg = &res.report.hygiene;
    assert!(
        !hyg.iter()
            .any(|h| h.kind == "HYG-OVER-SLICE-001" && h.file == "src/widgets.rs"),
        "companion .htmlx module must not trigger HYG-OVER-SLICE-001: {hyg:?}"
    );
    assert!(
        !hyg.iter()
            .any(|h| h.kind == "HYG-OVER-SLICE-001" && h.file == "src/barrel.rs"),
        "pure public catalog barrel must not trigger HYG-OVER-SLICE-001: {hyg:?}"
    );
    assert!(
        hyg.iter()
            .any(|h| h.kind == "HYG-OVER-SLICE-001" && h.file == "src/sliced.rs"),
        "private helper split must still trigger HYG-OVER-SLICE-001: {hyg:?}"
    );
}

#[test]
fn v67_precision_enum_partial_exhaustive_peer_and_recursive_walker() {
    let repo = make_temp_crate(
        "v67_enum_partial",
        &[(
            "src/lib.rs",
            r"
pub enum Ast {
    If { cond: i32, then_b: i32, else_b: i32, has_else: bool },
    Bin { op: i32, lhs: Box<Ast>, rhs: Box<Ast> },
    Lit(i32),
}
pub fn pass_a(node: &Ast) -> i32 {
    match node {
        Ast::If { cond, then_b, .. } => cond + then_b,
        Ast::Lit(v) => *v,
        _ => 0,
    }
}
pub fn pass_b(node: &Ast) -> i32 {
    match node {
        Ast::If { cond, has_else, .. } => cond + i32::from(*has_else),
        Ast::Lit(v) => *v,
        _ => 0,
    }
}
pub fn walk(node: &Ast) -> i32 {
    match node {
        Ast::Bin { lhs, rhs, .. } => walk(lhs) + walk(rhs),
        Ast::Lit(v) => *v,
        _ => 0,
    }
}
pub fn eval_full(node: &Ast) -> i32 {
    match node {
        Ast::Bin { op, lhs, rhs } => op + eval_full(lhs) + eval_full(rhs),
        Ast::Lit(v) => *v,
        _ => 0,
    }
}
pub fn render_bad(node: &Ast) -> i32 {
    match node {
        Ast::Bin { lhs, rhs, .. } => eval_full(lhs) + eval_full(rhs),
        Ast::Lit(v) => *v,
        _ => 0,
    }
}
",
        )],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let hits: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "SIG-PARTIAL-DESTRUCTURE-001")
        .collect();
    assert!(
        !hits.iter().any(|s| s.detail.contains("Ast::If")),
        "partial-only Ast::If peers must not mutually flag: {hits:?}"
    );
    assert_eq!(
        hits.len(),
        1,
        "expected only render_bad Ast::Bin (walk is pure recursive): {hits:?}"
    );
    assert!(
        hits[0].detail.contains("Ast::Bin missing op"),
        "hits={hits:?}"
    );
    assert!(
        hits[0].line > 30,
        "expected render_bad line, got {:?}",
        hits[0]
    );
}

#[test]
fn v67_zero_config_sans_io_aggregates_per_file() {
    let repo = make_temp_crate(
        "v67_sans_io_agg",
        &[(
            "src/lib.rs",
            concat!(
                "use std::path::Path;\n",
                "pub fn scan(p: &Path) -> bool {\n",
                "    let _ = std::fs::read_to_string(p);\n",
                "    let _ = std::fs::read_dir(p);\n",
                "    p.is_file() && p.is_dir()\n",
                "}\n",
            ),
        )],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let io_sigs: Vec<_> = res
        .report
        .signals
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.rule_id == "ARCH-SANS-IO-002")
        .collect();
    assert_eq!(
        io_sigs.len(),
        1,
        "expected 1 aggregated signal: {io_sigs:?}"
    );
    assert_eq!(io_sigs[0].severity, archgate::policy::Severity::Info);
    assert!(
        io_sigs[0].detail.contains("(+3 more)"),
        "detail={}",
        io_sigs[0].detail
    );
    assert!(
        io_sigs[0].message.contains("(+3 more in file"),
        "message={}",
        io_sigs[0].message
    );
}
