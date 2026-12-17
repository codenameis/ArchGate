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
    assert_eq!(cj["prod_limit"], 450);

    let m_mermaid = run_cli(&["map", "--format", "mermaid"]);
    let mm = String::from_utf8_lossy(&m_mermaid.stdout);
    assert!(mm.contains("flowchart TD") && mm.contains("cli --> core"));

    let m_json = run_cli(&["map", "--format", "json"]);
    let mj: serde_json::Value = serde_json::from_slice(&m_json.stdout).unwrap();
    assert_eq!(mj["zones"].as_array().unwrap().len(), 2);
}
