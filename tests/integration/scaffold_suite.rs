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
    assert!(agents_md.contains("450") && agents_md.contains("800"));

    let inv_md =
        std::fs::read_to_string(tmp.path().join(".agents/rules/rust-invariants.md")).unwrap();
    assert!(inv_md.lines().count() <= 15);
    assert!(inv_md.contains("450") && inv_md.contains("800"));

    let clippy_toml = std::fs::read_to_string(tmp.path().join("clippy.toml")).unwrap();
    assert!(clippy_toml.contains("await-holding-invalid-types"));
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

#[test]
fn rattle_e2e_review_loopback_slm_and_frontier_packet() {
    use archgate::audit::rattle_pipeline::*;
    use archgate::policy::NetworkMode;
    use archgate::workspace::WorkspacePaths;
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
        emit_packet_dir: Some(pdir.clone()),
        format: RattleOutputFormat::Compact,
        network: NetworkMode::Offline,
    };
    let res = run_rattle_review(&WorkspacePaths::new(tmp.path(), None).unwrap(), &opts).unwrap();
    server.join().unwrap();
    assert_eq!(res.exit_code, 16, "stdout={}", res.stdout);
    let sent = captured.lock().unwrap().clone();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&sent).unwrap()["chat_template_kwargs"]["enable_thinking"],
        false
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
