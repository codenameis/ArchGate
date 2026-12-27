#![cfg(test)]

mod audit_suite;
mod boundary_suite;
mod cli_e2e_suite;
mod cohesion_suite;
mod compressor_suite;
mod fixtures;
mod git_history_suite;
mod graph_rules_suite;
mod guard_suite;
mod policy_workspace;
mod report_suite;
mod scaffold_suite;
mod scip_suite;
mod vcs_suite;

#[test]
fn stub_zones_and_cli_entry_are_linked_and_callable() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = archgate::cli::run_with_io(
        ["archgate", "--version"],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out,
        &mut err,
    );
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(String::from_utf8(out).unwrap().contains("archgate"));
    assert_eq!(String::from_utf8(err).unwrap(), "");
    let entry: fn() -> std::process::ExitCode = archgate::cli::run;
    assert!(format!("{entry:p}").starts_with("0x"));
}

#[test]
fn governance_decisions_rationale_frozen_and_waivers_enforced_in_boundary() {
    use crate::fixtures::{make_temp_crate, run_git, write_file};
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::policy::{PolicyError, parse_boundaries_toml};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let boundaries = concat!(
        "[[decisions]]\nid = \"no_kernel_leak\"\n",
        "statement = \"Legacy must not import kernel directly\"\n",
        "rationale = \"Preserves kernel ABI stability\"\n",
        "[[zones]]\nname = \"kernel\"\nprofile = \"application\"\nmodules = [\"kernel\"]\n",
        "frozen = true\nrationale = \"Kernel is locked for Step 1\"\n",
        "[[zones]]\nname = \"core\"\nprofile = \"application\"\nmodules = [\"core\"]\n",
        "forbid_crates = [\"tokio\"]\ndecisions = [\"no_kernel_leak\"]\n",
        "[zones.forbid_reasons]\ntokio = \"Core must remain runtime-agnostic\"\n",
        "[[zones]]\nname = \"legacy\"\nprofile = \"application\"\nmodules = [\"legacy\"]\n",
        "[[waivers]]\nid = \"legacy_kernel_bridge\"\nrule = \"ARCH-001\"\n",
        "scope = \"src/legacy.rs\"\nreason = \"Temp bridge\"\nexpires = \"2099-12-31\"\n",
    );
    let tmp = make_temp_crate(
        "gov_demo",
        &[
            (
                "src/lib.rs",
                "pub mod kernel;\npub mod core;\npub mod legacy;\n",
            ),
            ("src/kernel.rs", "pub fn k() -> i32 { 1 }\n"),
            ("src/core.rs", "pub fn c() -> i32 { 2 }\n"),
            (
                "src/legacy.rs",
                "pub fn l() -> i32 { crate::kernel::k() }\n",
            ),
            ("boundaries.toml", boundaries),
        ],
    );
    run_git(tmp.path(), &["init"]);
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "init"]);
    write_file(tmp.path(), "src/kernel.rs", "pub fn k() -> i32 { 99 }\n");
    write_file(
        tmp.path(),
        "src/core.rs",
        "use tokio::runtime::Runtime;\npub fn c() -> i32 { 2 }\n",
    );

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        git_mode: GitMode::On,
        agent_env: AgentEnv::new(false),
        ..BoundaryOptions::default()
    };
    let res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 1);
    assert!(
        res.violations
            .iter()
            .any(|d| d.rule_id == "ARCH-FROZEN-001" && d.message.contains("Kernel is locked"))
    );
    assert!(res.violations.iter().any(|d| d.rule_id == "ARCH-001"
        && d.file == "src/core.rs"
        && d.message.contains("Core must remain runtime-agnostic")));
    assert!(!res.violations.iter().any(|d| d.file == "src/legacy.rs"));

    let bad = "[[zones]]\nname=\"a\"\nprofile=\"application\"\nmodules=[\"a\"]\ndecisions=[\"missing\"]\n";
    assert!(matches!(
        parse_boundaries_toml(bad).unwrap_err(),
        PolicyError::InvalidPolicy(_)
    ));

    write_file(
        tmp.path(),
        "boundaries.toml",
        &boundaries.replace("2099-12-31", "2020-01-01"),
    );
    let exp_res = run_boundary(&paths, &opts).unwrap();
    assert!(
        exp_res
            .violations
            .iter()
            .any(|d| d.rule_id == "WAIVER-EXPIRED")
    );
}

#[test]
fn pre_edit_hook_blocks_frozen_forbidden_use_unsafe_and_dual_loc_in_memory() {
    use crate::fixtures::{make_temp_crate, run_git};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let boundaries = concat!(
        "[[decisions]]\nid = \"no_async\"\nstatement = \"Core is synchronous\"\n",
        "[[zones]]\nname = \"core\"\nprofile = \"application\"\nmodules = [\"core\"]\n",
        "forbid_crates = [\"tokio\"]\ndecisions = [\"no_async\"]\n",
        "[[zones]]\nname = \"frozen\"\nprofile = \"application\"\nmodules = [\"frozen\"]\n",
        "frozen = true\nrationale = \"Do not modify frozen module\"\n",
    );
    let tmp = make_temp_crate(
        "pe_demo",
        &[
            ("src/lib.rs", "pub mod core;\npub mod frozen;\n"),
            ("src/core.rs", "pub fn ok() -> i32 { 1 }\n"),
            ("src/frozen.rs", "pub fn locked() {}\n"),
            ("boundaries.toml", boundaries),
        ],
    );
    run_git(tmp.path(), &["init"]);
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "init"]);

    let run_pe = |payload: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_archgate"))
            .arg("--root")
            .arg(tmp.path())
            .args(["hook", "pre-edit"])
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
        child.wait_with_output().unwrap()
    };

    let agy_frozen = serde_json::json!({"hookEventName":"PreToolUse","cwd":tmp.path(),"toolCall":{"name":"write_file","args":{"Path":"src/frozen.rs","Content":"pub fn locked() { let _ = 1; }\n"}}}).to_string();
    let out_f = run_pe(&agy_frozen);
    assert_eq!(out_f.status.code(), Some(0));
    let agy_resp: serde_json::Value = serde_json::from_slice(&out_f.stdout).unwrap();
    assert_eq!(agy_resp["decision"], "deny");
    assert!(
        agy_resp["reason"]
            .as_str()
            .unwrap()
            .contains("ARCH-FROZEN-001")
    );

    let out_c = run_pe(&serde_json::json!({"file_path":"src/core.rs","content":"use tokio::task;\npub fn ok() -> i32 { 1 }\n"}).to_string());
    assert_eq!(out_c.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_c.stderr).contains("Core is synchronous"));

    let out_u = run_pe(&serde_json::json!({"file_path":"src/core.rs","content":"pub fn ok() -> i32 { unsafe { 1 } }\n"}).to_string());
    assert_eq!(out_u.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_u.stderr).contains("ARCH-UNSAFE-001"));

    let out_l = run_pe(
        &serde_json::json!({"file_path":"src/core.rs","content":"pub fn x() {}\n".repeat(805)})
            .to_string(),
    );
    assert_eq!(out_l.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_l.stderr).contains("ARCH-LOC-001"));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/core.rs")).unwrap(),
        "pub fn ok() -> i32 { 1 }\n"
    );
}

#[test]
fn session_start_hook_injects_antigravity_map_and_raw_fallback() {
    use crate::fixtures::make_temp_crate;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let tmp = make_temp_crate(
        "ss_demo",
        &[
            ("src/lib.rs", "pub mod core;\n"),
            ("src/core.rs", "pub fn ok() {}\n"),
            (
                "boundaries.toml",
                "[[zones]]\nname=\"core\"\nprofile=\"application\"\nmodules=[\"core\"]\nfrozen=true\n",
            ),
        ],
    );
    let run_ss = |input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_archgate"))
            .arg("--root")
            .arg(tmp.path())
            .args(["hook", "session-start"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let agy_in =
        serde_json::json!({"hookEventName": "SessionStart", "workspacePaths": [tmp.path()]})
            .to_string();
    let agy_out = run_ss(&agy_in);
    assert_eq!(agy_out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&agy_out.stdout).unwrap();
    let msg = val["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg.contains("[archgate map]") && msg.contains("core [frozen"));

    let raw_out = run_ss("");
    assert_eq!(raw_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&raw_out.stdout).contains("archgate map:"));
}

#[test]
fn infer_generates_parseable_dag_with_cycles_and_unsafe_isolation() {
    use crate::fixtures::write_file;
    use archgate::policy::parse_boundaries_toml;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    for (rel, body) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/base\", \"crates/cyc_a\", \"crates/cyc_b\", \"crates/simd\", \"crates/app\"]\nresolver = \"2\"\n",
        ),
        (
            "crates/base/Cargo.toml",
            "[package]\nname = \"base\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        ("crates/base/src/lib.rs", "pub fn b() -> i32 { 1 }\n"),
        (
            "crates/cyc_a/Cargo.toml",
            "[package]\nname = \"cyc_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nbase = { path = \"../base\" }\ncyc_b = { path = \"../cyc_b\" }\n",
        ),
        (
            "crates/cyc_a/src/lib.rs",
            "pub fn a() -> i32 { base::b() }\n",
        ),
        (
            "crates/cyc_b/Cargo.toml",
            "[package]\nname = \"cyc_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncyc_a = { path = \"../cyc_a\" }\n",
        ),
        ("crates/cyc_b/src/lib.rs", "pub fn b() -> i32 { 2 }\n"),
        (
            "crates/simd/Cargo.toml",
            "[package]\nname = \"simd\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nbase = { path = \"../base\" }\n",
        ),
        (
            "crates/simd/src/lib.rs",
            "pub unsafe fn k() -> i32 { unsafe { base::b() } }\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsimd = { path = \"../simd\" }\ncyc_a = { path = \"../cyc_a\" }\n",
        ),
        (
            "crates/app/src/main.rs",
            "fn main() { let _ = cyc_a::a(); }\n",
        ),
    ] {
        write_file(tmp.path(), rel, body);
    }

    let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .arg("--root")
        .arg(tmp.path())
        .arg("infer")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let toml_text = String::from_utf8_lossy(&out.stdout);
    assert!(toml_text.contains("# Detected cycles: 1") && toml_text.contains("cyc_a <-> cyc_b"));

    let parsed = parse_boundaries_toml(&toml_text).unwrap();
    let simd_zone = parsed
        .zones
        .iter()
        .find(|z| z.crates.contains(&"simd".to_owned()))
        .unwrap();
    assert!(simd_zone.allow_unsafe && simd_zone.allow_depends_on.iter().any(|d| d == "L0_core"));

    let init_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .arg("--root")
        .arg(tmp.path())
        .args(["init", "--infer"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    assert!(
        std::fs::read_to_string(tmp.path().join("boundaries.toml"))
            .unwrap()
            .contains("allow_unsafe = true")
    );
}

#[test]
fn vet_detects_unowned_stale_refs_stale_allows_one_way_and_waiver_drift() {
    use crate::fixtures::make_temp_crate;
    use std::process::{Command, Stdio};

    let boundaries = concat!(
        "[[zones]]\nname = \"base\"\nprofile = \"application\"\nmodules = [\"base\", \"removed_mod\"]\n",
        "[[zones]]\nname = \"mid\"\nprofile = \"application\"\nmodules = [\"mid_a\", \"mid_b\"]\n",
        "allow_depends_on = [\"base\"]\nallow_intra_zone = true\n",
        "[[waivers]]\nid = \"exp_w\"\nrule = \"ARCH-001\"\nscope = \"src/base.rs\"\nreason = \"Exp\"\nexpires = \"2020-01-01\"\n",
        "[[waivers]]\nid = \"unused_w\"\nrule = \"ARCH-001\"\nscope = \"src/mid_a.rs\"\nreason = \"Unused\"\n",
    );
    let tmp = make_temp_crate(
        "vet_e2e",
        &[
            (
                "src/lib.rs",
                "pub mod base;\npub mod mid_a;\npub mod mid_b;\npub mod orphan;\n",
            ),
            ("src/base.rs", "pub fn x() -> i32 { 1 }\n"),
            ("src/mid_a.rs", "pub fn a() -> i32 { crate::mid_b::b() }\n"),
            ("src/mid_b.rs", "pub fn b() -> i32 { 2 }\n"),
            ("src/orphan.rs", "pub fn o() {}\n"),
            ("boundaries.toml", boundaries),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .arg("--root")
        .arg(tmp.path())
        .args(["vet", "--format", "json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let rep: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["status"], "drift");
    let has = |sec: &str, key: &str, val: &str| {
        rep[sec]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f[key].as_str().is_some_and(|s| s.contains(val)))
    };
    assert!(has("unowned", "target", "orphan"));
    assert!(has("stale_refs", "target", "removed_mod"));
    assert!(has("stale_allows", "target", "mid -> base"));
    assert!(has("one_way_candidates", "target", "mid_a -> mid_b"));
    assert!(has("waiver_findings", "rule_id", "VET-WAIVER-EXPIRED"));
    assert!(has("waiver_findings", "rule_id", "VET-WAIVER-UNUSED"));
}

#[test]
fn contract_and_map_render_compact_obligations_and_mermaid() {
    use crate::fixtures::make_temp_crate;
    use std::process::{Command, Stdio};

    let boundaries = concat!(
        "[[decisions]]\nid = \"pure_core\"\nstatement = \"Core stays pure\"\n",
        "[[zones]]\nname = \"core\"\nprofile = \"application\"\nmodules = [\"core\"]\nfrozen = true\ndecisions = [\"pure_core\"]\n",
        "[[zones]]\nname = \"cli\"\nprofile = \"app_shell\"\nmodules = [\"cli\"]\nallow_depends_on = [\"core\"]\n",
    );
    let tmp = make_temp_crate(
        "cm_demo",
        &[
            ("src/lib.rs", "pub mod core;\npub mod cli;\n"),
            ("src/core.rs", "pub fn core_api() -> i32 { 7 }\n"),
            (
                "src/cli.rs",
                "use crate::core::core_api;\npub fn main_call() -> i32 { core_api() }\n",
            ),
            ("boundaries.toml", boundaries),
        ],
    );
    let run_cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_archgate"))
            .arg("--root")
            .arg(tmp.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let c_text = run_cli(&["contract", "src/core.rs"]);
    assert_eq!(c_text.status.code(), Some(0));
    let ct = String::from_utf8_lossy(&c_text.stdout);
    assert!(ct.contains("zone=core frozen=true") && ct.contains("forbid_zones: [cli]"));
    assert!(
        ct.contains("decision.pure_core: Core stays pure") && ct.contains("downstream_zones: cli")
    );

    let c_json = run_cli(&["contract", "src/core.rs", "--format", "json"]);
    let cj: serde_json::Value = serde_json::from_slice(&c_json.stdout).unwrap();
    assert_eq!(cj["zone"]["name"], "core");
    assert_eq!(cj["zone"]["frozen"], true);
    assert_eq!(cj["prod_limit"], 800);
    assert_eq!(cj["total_limit"], 1100);

    let m_mermaid = run_cli(&["map", "--format", "mermaid"]);
    let mm = String::from_utf8_lossy(&m_mermaid.stdout);
    assert!(mm.contains("flowchart TD") && mm.contains("cli --> core"));

    let m_json = run_cli(&["map", "--format", "json"]);
    let mj: serde_json::Value = serde_json::from_slice(&m_json.stdout).unwrap();
    assert_eq!(mj["zones"].as_array().unwrap().len(), 2);
}

#[test]
fn v03_anti_evasion_tuple_smuggle_hollow_mod_and_router_exemption() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let prod = concat!(
        "pub struct PaintFrame { pub scroll: ((f32, f32), (f32, f32), f32), pub flags: (bool, bool, bool), pub pair: (usize, usize) }\n",
        "fn smuggle_fn(a: (i32, i32, i32, i32), b: (i32, i32), c: (i32, i32), d: i32) -> i32 { a.0 + b.0 + c.0 + d }\n",
        "#[expect(clippy::struct_excessive_bools, reason = \"blocked\")] pub struct TooManyBools { pub a: bool, pub b: bool, pub c: bool }\n",
        "#[expect(clippy::too_many_lines, reason = \"exhaustive router\")]\n",
        "pub fn dispatch_enum(x: Option<Result<i32, i32>>) -> i32 { match x { Some(Ok(v)) if v > 0 => v, Some(Ok(v)) => -v, Some(Err(e)) => e, None => 0 } }\n",
    );
    let tmp = make_temp_crate(
        "v03_evasion_a",
        &[
            ("src/lib.rs", "pub mod hollow;\npub mod logic;\n"),
            ("src/hollow.rs", "//! Empty module.\n"),
            ("src/logic.rs", prod),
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
            .any(|d| d.file == "src/hollow.rs" && d.message.contains("hollow"))
    );
    assert!(
        b_res
            .violations
            .iter()
            .any(|d| d.message.contains("struct_excessive_bools"))
    );
    assert!(
        !b_res
            .violations
            .iter()
            .any(|d| d.message.contains("too_many_lines"))
    );
    let h: Vec<String> = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            agent_env: AgentEnv::new(false),
            ..AuditOptions::default()
        },
    )
    .unwrap()
    .report
    .hygiene
    .iter()
    .map(|x| format!("{}:{}", x.kind, x.symbol))
    .collect();
    assert!(
        h.iter()
            .any(|s| s.starts_with("HYG-TUPLE-SMUGGLE-001:PaintFrame.scroll"))
    );
    assert!(
        h.iter()
            .any(|s| s.starts_with("HYG-TUPLE-SMUGGLE-001:PaintFrame.flags"))
    );
    assert!(
        h.iter()
            .any(|s| s.starts_with("HYG-TUPLE-SMUGGLE-001:smuggle_fn"))
    );
    assert!(!h.iter().any(|s| s.contains("PaintFrame.pair")));
}

#[test]
fn v03_anti_evasion_dead_silencers_and_discard_param_closure() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::graph::parse_local_ast_summary;
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let prod = concat!(
        "struct BoundaryPermit;\n",
        "fn bad_private(pack: i32, mode: i32, keep: i32, ptr: &BoundaryPermit) -> i32 { let _ = pack; drop(mode); let _ = ptr; keep + 1 }\n",
        "fn _sync_edges_guard(x: i32) -> i32 { let _ = std::mem::size_of::<i32>(); x }\n",
        "#[cfg(not(feature = \"tray\"))] fn platform_stub(proxy: i32) -> i32 { #[cfg(not(feature = \"tray\"))] let _ = proxy; 0 }\n",
        "pub fn call_all(v: &mut Vec<i32>) -> i32 { let _ = v.pop(); bad_private(1, 2, 3, &BoundaryPermit) + _sync_edges_guard(1) }\n",
    );
    let tmp = make_temp_crate("v03_evasion_b", &[("src/lib.rs", prod)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let h: Vec<String> = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            agent_env: AgentEnv::new(false),
            ..AuditOptions::default()
        },
    )
    .unwrap()
    .report
    .hygiene
    .iter()
    .map(|x| format!("{}:{}", x.kind, x.symbol))
    .collect();
    assert!(
        h.iter()
            .any(|s| s.contains("HYG-DEAD-SILENCER-001:underscore_prod_fn:_sync_edges_guard"))
    );
    assert!(
        h.iter()
            .any(|s| s.contains("HYG-DEAD-SILENCER-001:dead_size_query:size_of"))
    );
    assert!(
        h.iter()
            .any(|s| s.contains("HYG-UNUSED-PRIV-PARAM-001:bad_private::pack"))
    );
    assert!(
        h.iter()
            .any(|s| s.contains("HYG-UNUSED-PRIV-PARAM-001:bad_private::mode"))
    );
    assert!(!h.iter().any(|s| s.contains("bad_private::ptr")));
    assert!(!h.iter().any(|s| s.contains("platform_stub::proxy")));
    assert!(!h.iter().any(|s| s.contains("pop")));

    let clean_sum = parse_local_ast_summary(
        "pub fn ok(v: &mut Vec<i32>) -> Option<i32> { let _ = v.pop(); None }\n",
    )
    .unwrap();
    assert_eq!(clean_sum.dead_silencers, Vec::new());
    assert_eq!(clean_sum.tuple_smuggles, Vec::new());
}

#[test]
fn v03_test_evasion_soft_skip_and_unasserted_tail() {
    use archgate::graph::parse_local_ast_summary;

    let bad_src = r"
#[test]
fn soft_skip_gpu() { let Some(gpu) = try_init() else { return; }; assert!(gpu); }
#[test]
fn trailing_mutation_in_runner() { session.enter(|| { let mut c = make_sig(); assert_eq!(c.get(), 1); c.set(42); mount.dispose(); }); }
#[test]
fn clean_test_with_drop_teardown() { let g = acquire(); assert_eq!(g.val(), 7); drop(g); }
";
    let sum = parse_local_ast_summary(bad_src).unwrap();
    let rules: Vec<(&str, &str)> = sum
        .rule_violations
        .iter()
        .map(|v| (v.rule_id.as_str(), v.message.as_str()))
        .collect();
    assert!(
        rules
            .iter()
            .any(|(id, msg)| *id == "FAKE-TEST-007" && msg.contains("soft_skip_gpu"))
    );
    assert!(
        rules
            .iter()
            .any(|(id, msg)| *id == "FAKE-TEST-008" && msg.contains("trailing_mutation_in_runner"))
    );
    assert!(
        !rules
            .iter()
            .any(|(_, msg)| msg.contains("clean_test_with_drop_teardown"))
    );
}

#[test]
fn v03_rm_gui_lifecycle_signals_and_sans_io_zone() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let boundaries = "[[zones]]\nname = \"core\"\nprofile = \"application\"\nmodules = [\"core\"]\nsans_io = true\n";
    let src = concat!(
        "use std::sync::{OnceLock, RwLock}; use std::time::Duration;\n",
        "const POLL_DELAY: Duration = Duration::from_millis(12);\n",
        "static CACHE: OnceLock<RwLock<Vec<i32>>> = OnceLock::new();\n",
        "pub struct Widget { pub label: String }\n",
        "impl Widget {\n",
        "  pub fn slice_bad(&self, s: &str, n: usize) -> &str { let _x = &s[..n]; &self.label[..n] }\n",
        "  pub fn slice_good(s: &str, n: usize) -> &str { if s.is_char_boundary(n) { &s[..n] } else { s } }\n",
        "  pub fn reentry_bad(&self, scope: &Scope, cb: impl Fn()) { let g = self.inner.borrow_mut(); scope.dispose(); cb(); let _ = g; }\n",
        "  pub fn reentry_good(&self, scope: &Scope) { let g = self.inner.lock(); drop(g); scope.dispose(); }\n",
        "  pub fn cycle_bad(&self) { let tree = self.clone(); Effect::new(move || { tree.ping(); }); }\n",
        "  pub fn cycle_good(&self) { let weak = Rc::downgrade(&self.inner); Effect::new(move || { let _ = weak.upgrade(); }); }\n",
        "}\n",
        "pub fn cancel_bad(a: &mut Option<i32>, b: &mut Option<i32>) -> bool { a.take().is_some() || b.take().is_some() }\n",
        "pub fn cancel_good(a: &mut Option<i32>, b: &mut Option<i32>) -> bool { a.take().is_some() | b.take().is_some() }\n",
        "pub fn read_disk() -> std::io::Result<String> { std::fs::read_to_string(\"cfg.toml\") }\n",
        "pub fn spin_loop() { loop { std::thread::sleep(POLL_DELAY); } }\n",
    );
    let tmp = make_temp_crate(
        "v03_rm_a",
        &[
            ("boundaries.toml", boundaries),
            ("src/lib.rs", "pub mod core;\n"),
            ("src/core.rs", src),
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
            .any(|d| d.file == "src/core.rs" && d.message.contains("sans_io zone `core`"))
    );
    let sigs = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap()
    .report
    .signals
    .unwrap_or_default();
    let has = |r: &str, n: &str| sigs.iter().any(|s| s.rule_id == r && s.detail.contains(n));
    assert!(has("SIG-UTF8-SLICE-001", "s[..]") && has("SIG-UTF8-SLICE-001", "self.label[..]"));
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-UTF8-SLICE-001" && s.line == 7)
    );
    assert!(has("SIG-BORROW-REENTRY-001", "dispose") && has("SIG-BORROW-REENTRY-001", "cb"));
    assert!(has("SIG-RC-CYCLE-001", "tree") && !has("SIG-RC-CYCLE-001", "weak"));
    assert!(has("SIG-SHORTCIRCUIT-EFFECT-001", "||") && has("PERF-LOOP-001", "sleep(from_millis)"));
    assert!(has("SIG-GLOBAL-MUT-001", "CACHE"));
}

#[test]
fn v03_cqs_wildcard_chain_partial_hash_and_err_swallow() {
    use crate::fixtures::make_temp_crate;
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;

    let src = concat!(
        "pub enum Op { A, B, C, D }\n",
        "pub struct W;\n",
        "impl W {\n",
        "  pub fn has_active(&self) -> bool { let _g = self.inner.borrow_mut(); true }\n",
        "  pub fn validate_call(&self, name: &str) -> bool { self.call(name) }\n",
        "  pub fn call(&self, _name: &str) -> bool { true }\n",
        "}\n",
        "pub fn fallible_op() -> Result<(), String> { Ok(()) }\n",
        "pub fn swallow_bad(v: &mut Vec<i32>) { let _ = fallible_op(); let _ = v.pop(); let x = Box::leak(Box::new(1)); let _ = x; }\n",
        "pub fn dispatch_chain(op: Op) { match op { Op::A => {}, Op::B => {}, other => dispatch_tail(other) } }\n",
        "fn dispatch_tail(op: Op) { match op { Op::C => {}, Op::D => {}, _ => {} } }\n",
        "pub struct H { a: i32, b: i32 }\n",
        "impl std::hash::Hash for H { fn hash<S: std::hash::Hasher>(&self, _s: &mut S) { match self { H { a, .. } => { let _ = a; } } } }\n",
    );
    let tmp = make_temp_crate("v03_rm_b", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let sigs = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap()
    .report
    .signals
    .unwrap_or_default();
    let has = |r: &str, n: &str| sigs.iter().any(|s| s.rule_id == r && s.detail.contains(n));
    assert!(has("SIG-CQS-EFFECT-001", "has_active") && has("SIG-CQS-EFFECT-001", "validate_call"));
    assert!(has("SIG-WILDCARD-CHAIN-001", "dispatch_chain"));
    assert!(has("SIG-PARTIAL-DESTRUCTURE-001", "H { .. }"));
    assert!(has("SIG-ERR-SWALLOW-001", "fallible_op") && !has("SIG-ERR-SWALLOW-001", "pop"));
    assert!(has("SIG-GLOBAL-MUT-001", "Box::leak"));
}

#[test]
fn v03_lint_gap_and_mutants_pkg_slicing() {
    use crate::fixtures::{make_temp_crate, write_file};
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;

    let tmp = make_temp_crate(
        "v03_lint_gap",
        &[("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")],
    );
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname=\"v03_lint_gap\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[lints.clippy]\ntoo_many_lines=\"deny\"\n",
    );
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
    assert!(
        res.report
            .hygiene
            .iter()
            .any(|h| h.kind == "HYG-LINTS-GAP-001" && h.symbol.contains("indexing_slicing"))
    );

    let scope = archgate::compressor::resolve_cargo_scope(&archgate::compressor::ScopeInput {
        kind: archgate::compressor::ScopeKind::Fast,
        scope_mode: archgate::compressor::WorkspaceScopeMode::DiffDirty,
        dirty_files: &std::collections::BTreeSet::from(["src/lib.rs".to_owned()]),
        dirty_packages: &archgate::vcs::DirtyPackages {
            dirty_pkgs: std::collections::BTreeSet::from(["crate-a".to_owned()]),
            transitive_workspace_rdeps: std::collections::BTreeSet::from(["crate-b".to_owned()]),
        },
        receipt_extra_globs: &[],
    })
    .unwrap();
    assert_eq!(
        scope,
        archgate::compressor::CargoScope::Packages(vec!["crate-a".to_owned()])
    );
}
