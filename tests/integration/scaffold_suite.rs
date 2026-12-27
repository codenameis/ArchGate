use tempfile::TempDir;

use archgate::scaffold::{
    OverwritePolicy, ScaffoldError, ScaffoldMode, ScaffoldOptions, run_init, template_count,
};
use archgate::workspace::{AgentEnv, PrivilegedAction, WorkspaceError, WorkspacePaths};

use crate::fixtures::write_file;

#[test]
fn scaffold_deploys_seventeen_files_checks_drift_and_enforces_token_limits() {
    let tmp = TempDir::new().unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

    let dry = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::DryRun,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(dry.created.len(), 17);
    assert!(!tmp.path().join("clippy.toml").exists());

    let written = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(written.created.len(), template_count());

    let agents_lines = std::fs::read_to_string(tmp.path().join("AGENTS.md"))
        .unwrap()
        .lines()
        .count();
    let invariants_lines =
        std::fs::read_to_string(tmp.path().join(".agents/rules/rust-invariants.md"))
            .unwrap()
            .lines()
            .count();
    assert!(agents_lines <= 25, "AGENTS.md lines={agents_lines}");
    assert!(
        invariants_lines <= 15,
        "rust-invariants.md lines={invariants_lines}"
    );

    let check_ok = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Check,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(check_ok.exit_code, 0);
    assert_eq!(check_ok.drifted, Vec::<String>::new());

    let agents_lf = std::fs::read_to_string(tmp.path().join("AGENTS.md")).unwrap();
    write_file(tmp.path(), "AGENTS.md", &agents_lf.replace('\n', "\r\n"));
    let check_crlf = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Check,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(check_crlf.exit_code, 0);
}

#[test]
fn scaffold_detects_one_byte_drift_and_blocks_force_in_agent_mode() {
    let tmp = TempDir::new().unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let _written = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();

    let clippy = std::fs::read_to_string(tmp.path().join("clippy.toml")).unwrap();
    write_file(tmp.path(), "clippy.toml", &format!("{clippy} "));
    let check_drifted = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Check,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(check_drifted.exit_code, 1);
    assert_eq!(check_drifted.drifted, vec!["clippy.toml"]);

    let force_err = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::Force,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(true),
        },
    )
    .unwrap_err();
    assert!(matches!(
        force_err,
        ScaffoldError::Workspace(WorkspaceError::AgentForbiddenFlag(
            PrivilegedAction::InitForce
        ))
    ));
}

#[test]
fn v6_scaffold_deploys_rust_ste_reviewer_and_synced_templates() {
    let tmp = TempDir::new().unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_init(
        &paths,
        &ScaffoldOptions {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        },
    )
    .unwrap();
    assert_eq!(res.created.len(), 17);

    let agent_path = tmp.path().join(".agents/agents/rust-ste-reviewer/agent.md");
    assert!(agent_path.is_file());
    assert!(!tmp.path().join(".agents/agents/reviewer-agent.md").exists());

    let reviewer_md = std::fs::read_to_string(&agent_path).unwrap();
    assert!(reviewer_md.starts_with("---\n"));
    assert!(reviewer_md.contains("archgate audit"));
    assert!(reviewer_md.contains("REVIEW-ALLOW"));

    let agents_md = std::fs::read_to_string(tmp.path().join("AGENTS.md")).unwrap();
    assert!(agents_md.lines().count() <= 25);
    assert!(agents_md.contains("800") && agents_md.contains("1,100"));

    let inv_md =
        std::fs::read_to_string(tmp.path().join(".agents/rules/rust-invariants.md")).unwrap();
    assert!(inv_md.lines().count() <= 15);
    assert!(inv_md.contains("800") && inv_md.contains("1,100"));

    let clippy_toml = std::fs::read_to_string(tmp.path().join("clippy.toml")).unwrap();
    assert!(clippy_toml.contains("await-holding-invalid-types"));
    assert!(clippy_toml.contains("too-many-lines-threshold = 120"));
    assert!(clippy_toml.contains("cognitive-complexity-threshold = 20"));
}

#[test]
fn rattle_e2e_trust_lock_and_tier2_inline_diagnostics() {
    use archgate::audit::rattle_pipeline::{
        RattleCheckOptions, RattleScopeMode, run_rattle_check, run_rattle_trust_lock,
    };
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"rattle_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let cfg = "[workspace]\nmax_inline_diagnostics = 3\n[trust_boundary]\nprotected_globs = [\"rattle-gate.toml\"]\n[tcb]\nallowed_modules = [\"ffi_only\"]\n";
    std::fs::write(tmp.path().join("rattle-gate.toml"), cfg).unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        "pub fn entry() -> i32 { 0 }\n",
    )
    .unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let lock = run_rattle_trust_lock(&paths, AgentEnv::new(false), &[]).unwrap();
    assert_eq!(lock.exit_code, 0);
    assert!(tmp.path().join(".rattle-gate/trust.lock").is_file());
    std::fs::write(
        tmp.path().join("src/utils.rs"),
        "pub fn bad(x: i32) -> i32 { let _ = unsafe { std::ptr::null::<i32>().read() }; if x > 42 { x } else { 0 } }\n",
    )
    .unwrap();
    let opts = RattleCheckOptions {
        scope: RattleScopeMode::Full,
        fast_ast_only: true,
        hook_exit_code: None,
        offline: true,
    };
    let res = run_rattle_check(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 12, "stdout={}", res.stdout);
    assert!(res.stdout.contains("RG-COH-001"), "stdout={}", res.stdout);
    assert!(res.stdout.lines().count() <= 4, "stdout={}", res.stdout);
    let hook = run_rattle_check(
        &paths,
        &RattleCheckOptions {
            hook_exit_code: Some(2),
            ..opts
        },
    )
    .unwrap();
    assert_eq!(hook.exit_code, 2);
    std::fs::write(
        tmp.path().join("rattle-gate.toml"),
        format!("{cfg}\n# tampered\n"),
    )
    .unwrap();
    let tamper = run_rattle_check(&paths, &opts).unwrap();
    assert_eq!(tamper.exit_code, 10, "stdout={}", tamper.stdout);
    assert!(
        tamper.stdout.contains("RG-TRUST-001"),
        "stdout={}",
        tamper.stdout
    );
}

#[test]
fn rattle_e2e_hollow_stub_returns_exit_13() {
    use archgate::audit::rattle_pipeline::{RattleCheckOptions, RattleScopeMode, run_rattle_check};
    use archgate::workspace::WorkspacePaths;

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"stub_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        "pub fn compute(alpha: i32) -> i32 { 0 }\n",
    )
    .unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let hack = run_rattle_check(
        &paths,
        &RattleCheckOptions {
            scope: RattleScopeMode::Full,
            fast_ast_only: true,
            hook_exit_code: None,
            offline: true,
        },
    )
    .unwrap();
    assert_eq!(hack.exit_code, 13, "stdout={}", hack.stdout);
    assert!(
        hack.stdout.contains("RG-HACK-004"),
        "stdout={}",
        hack.stdout
    );
}

#[test]
fn rattle_e2e_spec_lock_and_mermaid_graph_diff() {
    use archgate::audit::rattle_pipeline::{
        RattleCheckOptions, RattleScopeMode, run_rattle_check, run_rattle_spec_lock,
    };
    use archgate::workspace::WorkspacePaths;

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("specs")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"mmd_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("rattle-gate.toml"),
        "[mermaid]\nspec_dir = \"specs\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        "pub enum OrderState { Draft }\npub fn finish() {}\n",
    )
    .unwrap();
    let spec_path = tmp.path().join("specs/order.mmd");
    let body = "stateDiagram-v2\n%% rust_enum: f = core::OrderState\n%% rust_state: A = OrderState::Draft\n%% rust_state: B = OrderState::Done\n%% rust_fn: A --> B = core::finish\n[*] --> A\nA --> B\n";
    std::fs::write(&spec_path, body).unwrap();
    let orig_perms = std::fs::metadata(&spec_path).unwrap().permissions();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let bad_lock = run_rattle_spec_lock(&paths, &[]).unwrap();
    assert_eq!(bad_lock.exit_code, 15, "stdout={}", bad_lock.stdout);
    assert!(
        bad_lock.stdout.contains("RG-MMD-003"),
        "stdout={}",
        bad_lock.stdout
    );
    std::fs::write(&spec_path, format!("{body}B --> [*]\n")).unwrap();
    let ok_lock = run_rattle_spec_lock(&paths, &[]).unwrap();
    assert_eq!(ok_lock.exit_code, 0, "stdout={}", ok_lock.stdout);
    let diff = run_rattle_check(
        &paths,
        &RattleCheckOptions {
            scope: RattleScopeMode::Full,
            fast_ast_only: true,
            hook_exit_code: None,
            offline: true,
        },
    )
    .unwrap();
    std::fs::set_permissions(&spec_path, orig_perms).unwrap();
    assert_eq!(diff.exit_code, 15, "stdout={}", diff.stdout);
    assert!(diff.stdout.contains("RG-MMD-005"), "stdout={}", diff.stdout);
}

fn spawn_mock_slm_server() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<String>>,
    std::thread::JoinHandle<()>,
) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(String::new()));
    let cap = Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        for s in listener.incoming().take(2) {
            let (mut s, mut buf) = (s.unwrap(), vec![0u8; 65_536]);
            let n = s.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            if raw.starts_with("GET /health ") {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}").unwrap();
                continue;
            }
            let body = raw.split_once("\r\n\r\n").unwrap().1.to_owned();
            *cap.lock().unwrap() = body.clone();
            let req: serde_json::Value = serde_json::from_str(&body).unwrap();
            let rid = req["messages"][1]["content"]
                .as_str()
                .unwrap_or("")
                .lines()
                .find_map(|l| l.strip_prefix("request_id="))
                .unwrap_or("req-1")
                .trim();
            let inner = serde_json::json!({"request_id": rid, "task_kind": "err_swallow_vs_fallback", "cited_lines": [1], "rationale": "Critical parse failure swallowed.", "verdict": "VIOLATION", "confidence": 0.94});
            let pay = serde_json::json!({"choices": [{"message": {"role": "assistant", "content": inner.to_string()}}]}).to_string();
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pay}", pay.len()).as_bytes()).unwrap();
        }
    });
    (addr, captured, server)
}

#[test]
fn rattle_e2e_review_loopback_slm_and_frontier_packet() {
    use archgate::audit::rattle_pipeline::*;
    use archgate::policy::NetworkMode;
    use archgate::workspace::WorkspacePaths;

    let (addr, captured, server) = spawn_mock_slm_server();
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"slm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("rattle-gate.toml"), format!("[slm_sidecar]\nendpoint = \"http://{addr}/v1/chat/completions\"\nmax_slices_per_audit = 4\n")).unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        "pub fn load_port(raw: &str) -> u16 { raw.parse::<u16>().unwrap_or_default() }\n",
    )
    .unwrap();
    let pdir = tmp.path().join(".rattle-gate");
    let opts = RattleReviewOptions {
        slm_policy: SlmRunPolicy::RequiredNoAutostart,
        skip_mutants: true,
        fail_on_escalation: true,
        arch_warn_policy: ArchWarnPolicy::ReportOnly,
        emit_packet_dir: Some(pdir.clone()),
        format: RattleOutputFormat::Compact,
        network: NetworkMode::Offline,
    };
    let res = run_rattle_review(&WorkspacePaths::new(tmp.path(), None).unwrap(), &opts).unwrap();
    server.join().unwrap();
    assert_eq!(res.exit_code, 16, "stdout={}", res.stdout);
    let sent = captured.lock().unwrap().clone();
    let sent_json: serde_json::Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(sent_json["chat_template_kwargs"]["enable_thinking"], true);
    assert_eq!(
        sent_json["chat_template_kwargs"]["reasoning_effort"],
        "xhigh"
    );
    assert!(sent.contains("[STATIC_FACTS]") && res.stdout.contains("VIOLATION"));
    let pjson: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(pdir.join("frontier_packet.json")).unwrap())
            .unwrap();
    assert_eq!(pjson["gate_attestation"]["slm_status"], "ESCALATED");
    assert_eq!(
        pjson["escalated_suspicious_slices"][0]["slm_verdict"],
        "VIOLATION"
    );
    assert!(
        std::fs::read_to_string(pdir.join("frontier_packet.md"))
            .unwrap()
            .contains("cited_lines")
    );
}

#[test]
fn rattle_reg_config_and_tcb_cohesion_rules() {
    use archgate::graph::rattle_rules::{
        RattleFileInput, check_file_rattle_rules, check_workspace_data_clumps,
        collect_workspace_facts,
    };
    use archgate::policy::{RattleGateConfig, parse_rattle_gate_toml};

    assert!(
        parse_rattle_gate_toml("[slm_sidecar]\nescalation_confidence_threshold = 1.5\n").is_err()
    );
    assert!(parse_rattle_gate_toml("[slm_sidecar]\nunknown_typo_key = true\n").is_err());
    let mut cfg = RattleGateConfig::default();
    cfg.allow_tcb_module("ffi");
    assert!(cfg.is_tcb_path("src/ffi.rs", "demo"));
    assert!(!cfg.is_tcb_path("src/traffic.rs", "demo"));

    let big_body = "pub fn ok() { if true {} else if false {} else if true {} else if false {} else if true {} }\n".repeat(810);
    let f_top_cfg = RattleFileInput {
        rel_path: "src/big.rs",
        crate_name: "demo",
        source: &format!(
            "#![forbid(unsafe_code)]\n#[cfg(test)]\nmod d {{}}\nuse crate::{{a, b, c}};\n{big_body}"
        ),
        is_dedicated_test: false,
        is_workspace_lib_or_mod: false,
    };
    let facts = collect_workspace_facts(std::slice::from_ref(&f_top_cfg), &cfg);
    let d_big = check_file_rattle_rules(&f_top_cfg, &cfg, &facts, None);
    assert!(!d_big.iter().any(|d| d.rule_id == "RG-TRUST-004"));
    assert!(
        d_big
            .iter()
            .any(|d| d.rule_id == "RG-COH-002" && d.message.contains("prod_loc"))
    );
    assert!(!d_big.iter().any(|d| d.message.contains("nesting")));

    let tramp = RattleFileInput {
        rel_path: "src/tramp.rs",
        crate_name: "demo",
        source: "fn leaf(x: i32) -> i32 { x + 1 }\nfn mid(x: i32) -> i32 { leaf(x) }\npub fn top(x: i32) -> i32 { mid(x) }\n",
        is_dedicated_test: false,
        is_workspace_lib_or_mod: false,
    };
    let td = check_workspace_data_clumps(&cfg, &collect_workspace_facts(&[tramp], &cfg));
    assert!(
        td.iter()
            .any(|d| d.rule_id == "RG-COH-005" && d.message.contains("tramp data"))
    );
}

#[test]
fn rattle_reg_tcb_hacks_and_macro_test_oracles() {
    use archgate::graph::rattle_rules::{
        RattleFileInput, check_file_rattle_rules, collect_workspace_facts,
    };
    use archgate::policy::RattleGateConfig;

    let cfg = RattleGateConfig::default();
    let f_allow = RattleFileInput {
        rel_path: "src/bypass.rs",
        crate_name: "demo",
        source: concat!(
            "pub struct S;\n",
            "impl S { pub unsafe fn bad_m(&self) {} }\n",
            "#[unsafe(no_mangle)] pub extern \"C\" fn exp() {}\n",
            "pub fn f(x: Option<i32>) -> i32 { #[allow(clippy::unwrap_used)] let y = x.unwrap_or(1); y }\n",
            "pub fn stub(a: i32, b: i32) -> i32 { let _ = a; let _ = b; 0 }\n",
            "pub fn swallow(s: &str) -> u16 { s.parse::<u16>().unwrap_or_default() }\n",
            "pub fn opt_ok(v: &[u8]) -> u8 { v.first().copied().unwrap_or(0) }\n",
        ),
        is_dedicated_test: false,
        is_workspace_lib_or_mod: false,
    };
    let f_test = RattleFileInput {
        rel_path: "tests/t.rs",
        crate_name: "demo",
        source: concat!(
            "#[test]\nfn macro_calls_prod() { assert_eq!(swallow(\"1\"), 1); }\n",
            "#[test]\nfn orphan_vec_new() { let v: Vec<i32> = Vec::new(); assert_eq!(v.len(), 0); }\n",
        ),
        is_dedicated_test: true,
        is_workspace_lib_or_mod: false,
    };
    let facts = collect_workspace_facts(&[f_allow.clone(), f_test.clone()], &cfg);
    let d_allow = check_file_rattle_rules(&f_allow, &cfg, &facts, None);
    assert!(d_allow.iter().any(|d| d.rule_id == "RG-TRUST-004"));
    assert!(
        d_allow
            .iter()
            .any(|d| d.rule_id == "RG-TCB-001" && d.message.contains("unsafe fn"))
    );
    assert!(
        d_allow
            .iter()
            .any(|d| d.rule_id == "RG-TCB-001" && d.message.contains("exported_ffi_symbol"))
    );
    assert!(d_allow.iter().any(|d| d.rule_id == "RG-HACK-004"));
    assert_eq!(
        d_allow
            .iter()
            .filter(|d| d.rule_id == "RG-HACK-005")
            .count(),
        1
    );
    let d_test = check_file_rattle_rules(&f_test, &cfg, &facts, None);
    assert!(
        d_test
            .iter()
            .any(|d| d.rule_id == "RG-TEST-002" && d.message.contains("orphan_vec_new"))
    );
    assert!(
        !d_test
            .iter()
            .any(|d| d.rule_id == "RG-TEST-002" && d.message.contains("macro_calls_prod"))
    );
}

#[test]
fn rattle_reg_monotonicity_and_packet_budget() {
    use archgate::audit::frontier_packet::{
        ArchitectureSummary, BusinessLogicUnit, MutationSummary, PacketBuildInput,
        build_frontier_packet_with_budget,
    };
    use archgate::graph::rattle_rules::check_baseline_test_monotonicity;
    use archgate::graph::slice_facts::{SlmSliceCandidate, extract_slm_candidates};
    use archgate::policy::RattleDiagnostic;

    let ok_mono = check_baseline_test_monotonicity(
        "tests/m.rs",
        "#[test] fn a() { assert_eq!(1, 1); }",
        "#[test] fn a() { assert_eq!(1, 1); assert!(2 >= 1); }",
    );
    assert_eq!(ok_mono, [] as [RattleDiagnostic; 0]);
    let bad_mono =
        check_baseline_test_monotonicity("tests/m.rs", "#[test] fn a() {}", "fn broken( {");
    assert!(bad_mono.iter().any(|d| d.rule_id == "RG-TRUST-003"));
    let cands = extract_slm_candidates(
        "src/s.rs",
        "pub fn f(unused: i32, v: &[u8]) -> i32 { let _ = v.first().unwrap_or(&0); 42 }\n",
        "domain",
        80,
        0,
    );
    assert_eq!(cands, [] as [SlmSliceCandidate; 0]);
    let units = (0..20)
        .map(|i| BusinessLogicUnit {
            symbol_path: format!("f{i}"),
            file_range: "1-20".to_owned(),
            unified_diff_or_slice: "x".repeat(4_000),
            paired_test_assertions: Vec::new(),
        })
        .collect();
    let pkt = build_frontier_packet_with_budget(
        PacketBuildInput {
            base_oid: "a".to_owned(),
            head_oid: "b".to_owned(),
            trust_lock_sha256: "c".to_owned(),
            touched_files: vec!["src/a.rs".to_owned()],
            slm_status: "PASSED".to_owned(),
            mutation_summary: MutationSummary {
                total_mutants: 0,
                caught: 0,
                excepted: 0,
                survived: 0,
                redundant_new_tests: 0,
            },
            mermaid_specs_checked: Vec::new(),
            resolved_signatures: Vec::new(),
            slm_records: Vec::new(),
            business_logic_review_units: units,
        },
        2_000,
        ArchitectureSummary {
            layer_edges_added: Vec::new(),
            mermaid_specs_checked: Vec::new(),
            spec_minus_code: Vec::new(),
            code_minus_spec: Vec::new(),
        },
        ("PASSED", "PASSED", "PASSED"),
    );
    assert!(
        pkt.estimated_tokens() <= 2_000,
        "est={}",
        pkt.estimated_tokens()
    );
}

#[test]
fn rattle_reg_mermaid_layer_dag_review_gate_and_deep_flow_timeout() {
    use archgate::audit::rattle_pipeline::{
        RattleCheckOptions, RattleOutputFormat, RattleReviewOptions, RattleScopeMode, SlmRunPolicy,
        run_rattle_check, run_rattle_review,
    };
    use archgate::boundary::mermaid_spec::verify_and_lock_specs;
    use archgate::compressor::deep_flow::{
        DeepFlowAnalyzer, FlowError, FlowQuery, StdioDeepFlowProvider,
    };
    use archgate::policy::{NetworkMode, parse_rattle_gate_toml};
    use archgate::workspace::WorkspacePaths;
    use std::collections::BTreeMap;

    let tmp_mmd = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp_mmd.path().join("specs")).unwrap();
    let spec_rel = "specs/arch.mmd".to_owned();
    std::fs::write(tmp_mmd.path().join(&spec_rel), "flowchart TD\n%% rust_layer: L0 = domain\n%% rust_layer: L1 = infra\n%% rust_mod: A = c::a\n%% rust_mod: B = c::b\nsubgraph L0\nA\nend\nsubgraph L1\nB\nend\nA --> B\n").unwrap();
    let layer_cfg = parse_rattle_gate_toml("[[layers]]\nname = \"domain\"\nmodules = [\"a\"]\nallow_depends_on = []\n[[layers]]\nname = \"infra\"\nmodules = [\"b\"]\nallow_depends_on = [\"domain\"]\n").unwrap();
    let mmd_err = verify_and_lock_specs(tmp_mmd.path(), &layer_cfg, &[spec_rel], &BTreeMap::new())
        .unwrap_err();
    assert!(mmd_err.iter().any(|d| d.rule_id == "RG-MMD-004"));

    let tmp_rev = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp_rev.path().join("src")).unwrap();
    std::fs::write(
        tmp_rev.path().join("Cargo.toml"),
        "[package]\nname = \"gate_block\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp_rev.path().join("src/utils.rs"), "pub fn x() {}\n").unwrap();
    std::fs::write(tmp_rev.path().join("src/lib.rs"), "pub mod utils;\n").unwrap();
    let p_rev = WorkspacePaths::new(tmp_rev.path(), None).unwrap();
    let rev_opts = RattleReviewOptions {
        slm_policy: SlmRunPolicy::Disabled,
        skip_mutants: true,
        fail_on_escalation: false,
        arch_warn_policy: archgate::audit::rattle_pipeline::ArchWarnPolicy::ReportOnly,
        emit_packet_dir: None,
        format: RattleOutputFormat::Compact,
        network: NetworkMode::Offline,
    };
    assert_eq!(run_rattle_review(&p_rev, &rev_opts).unwrap().exit_code, 12);
    let chk_opts = RattleCheckOptions {
        scope: RattleScopeMode::Full,
        fast_ast_only: true,
        hook_exit_code: None,
        offline: true,
    };
    assert_eq!(run_rattle_check(&p_rev, &chk_opts).unwrap().exit_code, 12);

    let tmp_hang = TempDir::new().unwrap();
    let script = tmp_hang.path().join("hang.cmd");
    std::fs::write(&script, "@echo off\r\nping -n 6 127.0.0.1 >nul\r\n").unwrap();
    let provider = StdioDeepFlowProvider::new("hang", script.display().to_string());
    assert_eq!(provider.provider_id(), "hang");
    let query = FlowQuery {
        schema_version: "1.0".to_owned(),
        workspace_root: tmp_hang.path().display().to_string(),
        crate_name: "demo".to_owned(),
        target_functions: Vec::new(),
        budget_ms: 150,
    };
    assert!(matches!(
        provider.analyze_crate(&query).unwrap_err(),
        FlowError::Timeout(150)
    ));
}

#[test]
fn rattle_reg_precision_tuning_zero_false_positives() {
    use archgate::compressor::clippy_force::parse_clippy_json_to_rattle;
    use archgate::graph::rattle_rules::{
        RattleFileInput, check_file_rattle_rules_with_context, check_workspace_data_clumps,
        collect_workspace_facts,
    };
    use archgate::policy::parse_rattle_gate_toml;
    use std::collections::BTreeSet;

    let dup_jsonl = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"code\":{\"code\":\"clippy::too_many_arguments\"},\"message\":\"too many (6/5)\",\"spans\":[{\"file_name\":\"src/a.rs\",\"line_start\":10,\"column_start\":1,\"is_primary\":true}]}}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"code\":{\"code\":\"clippy::too_many_arguments\"},\"message\":\"too many (6/5)\",\"spans\":[{\"file_name\":\"src/a.rs\",\"line_start\":10,\"column_start\":1,\"is_primary\":true}]}}\n",
    );
    assert_eq!(parse_clippy_json_to_rattle(dup_jsonl).len(), 1);

    let cfg = parse_rattle_gate_toml(
        "[[layers]]\nname = \"parsers\"\nmodules = [\"ingress\"]\nrole = \"ingress_parser\"\n",
    )
    .unwrap();
    let sub_parser = RattleFileInput {
        rel_path: "src/ingress/decoder.rs",
        crate_name: "demo",
        source: concat!(
            "const PROTO_TAG: &str = \"MAGIC_HDR\";\n",
            "pub fn decode(code: u8) -> bool { match code { 10 | 11 | 12 => true, _ => false } }\n",
            "pub fn has_pair(items: &[u8]) -> bool { items.len() >= 2 }\n",
            "pub fn is_magic(s: &str) -> bool { s == \"MAGIC_HDR\" }\n",
            "pub fn sniff_bad(s: &str) -> bool { s == \"secret_case\" }\n",
            "pub fn loop_pred(items: &[u8]) -> bool { for &x in items { if x == 1 { return true; } } false }\n",
            "pub fn real_stub(x: u32) -> u32 { let _y = x + 1; 0 }\n",
            "pub fn sink_pass(v: u32, out: &mut Vec<u32>) { sink_mid(v, out); }\n",
            "fn sink_mid(v: u32, out: &mut Vec<u32>) { out.push(v); }\n",
            "pub fn hop0(raw: u32) { hop1(raw); }\n",
            "fn hop1(raw: u32) { hop2(raw); }\n",
            "fn hop2(raw: u32) { let _ = raw + 1; }\n",
            "pub fn cross0(a: u32, b: u32) { cross1(a, b); }\n",
            "fn cross1(x: u32, y: u32) { cross2(y, 0); let _ = x + 1; }\n",
            "fn cross2(p: u32, q: u32) { let _ = p + q; }\n",
            "#[cfg(test)]\nmod tests {\n",
            "#[test]\nfn t() { let inp = \"secret_case\"; assert!(!super::is_magic(\"not_expected_err\")); assert!(super::sniff_bad(inp)); }\n",
            "}\n",
        ),
        is_dedicated_test: false,
        is_workspace_lib_or_mod: true,
    };
    let facts = collect_workspace_facts(std::slice::from_ref(&sub_parser), &cfg);
    let added: BTreeSet<usize> = (1..=30).collect();
    let diags = check_file_rattle_rules_with_context(&sub_parser, &cfg, &facts, Some(&added), None);
    let clumps = check_workspace_data_clumps(&cfg, &facts);

    let has = |list: &[archgate::policy::RattleDiagnostic], r: &str, s: &str| {
        list.iter()
            .any(|d| d.rule_id == r && (s.is_empty() || d.message.contains(s)))
    };
    assert!(!has(&diags, "RG-RUST-004", ""));
    assert!(!has(&diags, "RG-RUST-001", ""));
    assert!(has(&diags, "RG-HACK-004", "real_stub"));
    assert!(!has(&diags, "RG-HACK-004", "loop_pred"));
    assert!(has(&diags, "RG-HACK-003", "secret_case"));
    assert!(!has(&diags, "RG-HACK-003", "MAGIC_HDR"));
    assert!(has(&clumps, "RG-COH-005", "hop0"));
    assert!(!has(&clumps, "RG-COH-005", "sink_pass"));
    assert!(has(&clumps, "RG-COH-005", "'b'"));
    assert!(!has(&clumps, "RG-COH-005", "'a'"));
}
