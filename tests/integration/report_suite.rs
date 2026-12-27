use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;

use crate::fixtures::write_file;

fn list_rel_files(root: &Path) -> BTreeSet<String> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            e.path()
                .strip_prefix(root)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .collect()
}

fn make_problem_crate() -> TempDir {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"demo_report\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "src/lib.rs",
        "pub mod utils;\npub fn parse_port(raw: &str) -> u16 { raw.parse::<u16>().unwrap_or_default() }\npub fn hollow(input: &str) -> String { let _ = input; String::new() }\n",
    );
    write_file(
        tmp.path(),
        "src/utils.rs",
        "pub fn helper() -> i32 { 42 }\n",
    );
    tmp
}

#[test]
fn standalone_report_read_only_without_git_or_config_and_llm_off() {
    let tmp = make_problem_crate();
    let before = list_rel_files(tmp.path());

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = archgate::cli::run_with_io(
        ["archgate", "report", tmp.path().to_str().unwrap()],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    let md = String::from_utf8(stdout).unwrap();
    assert!(md.contains("# ArchGate Standalone Review Report"));
    assert!(md.contains("DISABLED (opt-in via --with-local-slm)"));
    assert!(md.contains("RG-COH-001"), "md={md}");
    assert!(md.contains("RG-HACK-005"), "md={md}");
    assert!(md.contains("RG-HACK-004"), "md={md}");
    assert_eq!(list_rel_files(tmp.path()), before, "target folder mutated");

    let out_dir = TempDir::new().unwrap();
    let out_file = out_dir.path().join("report.json");
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let fail_code = archgate::cli::run_with_io(
        [
            "archgate",
            "report",
            tmp.path().to_str().unwrap(),
            "--format",
            "json",
            "--out",
            out_file.to_str().unwrap(),
            "--fail-on-issues",
        ],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out2,
        &mut err2,
    );
    assert_eq!(fail_code, ExitCode::from(1));
    assert!(String::from_utf8(out2).unwrap().contains("REPORT_WRITTEN"));
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(parsed["read_only"], true);
    assert!(parsed["summary"]["total_issues"].as_u64().unwrap() >= 2);
    assert_eq!(list_rel_files(tmp.path()), before, "target folder mutated");
}

fn spawn_mock_xhigh_server() -> (u16, Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_srv = Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 16_384];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let pay = if req.starts_with("GET /health") {
                r#"{"status":"ok"}"#.to_owned()
            } else {
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                *cap_srv.lock().unwrap() = body.to_owned();
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                let user_msg = parsed["messages"][1]["content"].as_str().unwrap_or("");
                let rid = user_msg
                    .lines()
                    .find_map(|l| l.strip_prefix("request_id: "))
                    .unwrap_or("triage-0001")
                    .trim();
                let kind = user_msg
                    .lines()
                    .find_map(|l| l.strip_prefix("task_kind: "))
                    .unwrap_or("SEMANTIC_HOLLOW_STUB")
                    .trim();
                let inner = serde_json::json!({
                    "request_id": rid,
                    "task_kind": kind,
                    "cited_lines": [2],
                    "rationale": "Input parameter is unused and constant default is returned.",
                    "verdict": "VIOLATION",
                    "confidence": 0.96
                });
                serde_json::json!({
                    "choices": [{"message": {"role": "assistant", "content": inner.to_string()}}]
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pay}",
                pay.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });
    (port, captured, server)
}

#[test]
fn standalone_report_with_local_slm_enforces_xhigh() {
    let tmp = make_problem_crate();
    let (port, captured, server) = spawn_mock_xhigh_server();
    let cfg_dir = TempDir::new().unwrap();
    let cfg_file = cfg_dir.path().join("custom-rattle.toml");
    std::fs::write(
        &cfg_file,
        format!(
            "[slm_sidecar]\nendpoint = \"http://127.0.0.1:{port}/v1/chat/completions\"\nmax_slices_per_audit = 4\n"
        ),
    )
    .unwrap();
    let before = list_rel_files(tmp.path());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = archgate::cli::run_with_io(
        [
            "archgate",
            "--config",
            cfg_file.to_str().unwrap(),
            "report",
            tmp.path().to_str().unwrap(),
            "--with-local-slm",
            "--no-autostart-slm",
            "--max-slm-slices",
            "1",
            "--format",
            "json",
        ],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out,
        &mut err,
    );
    server.join().unwrap();
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "stderr={}",
        String::from_utf8_lossy(&err)
    );
    let sent: serde_json::Value = serde_json::from_str(&captured.lock().unwrap()).unwrap();
    assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], true);
    assert_eq!(sent["chat_template_kwargs"]["reasoning_effort"], "xhigh");
    assert_eq!(sent["max_tokens"], 4_096);
    let rep: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(rep["slm_status"], "ESCALATED (xhigh)");
    assert_eq!(rep["slm_findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        list_rel_files(tmp.path()),
        before,
        "must not write slm_audit.jsonl into target"
    );
}

#[test]
fn standalone_report_degrades_cleanly_when_slm_unreachable() {
    let tmp = make_problem_crate();
    let cfg_dir = TempDir::new().unwrap();
    let cfg_file = cfg_dir.path().join("custom-rattle.toml");
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(
        &cfg_file,
        format!("[slm_sidecar]\nendpoint = \"http://127.0.0.1:{dead_port}/v1/chat/completions\"\n"),
    )
    .unwrap();
    let mut deg_out = Vec::new();
    let mut deg_err = Vec::new();
    let deg_code = archgate::cli::run_with_io(
        [
            "archgate",
            "--config",
            cfg_file.to_str().unwrap(),
            "report",
            tmp.path().to_str().unwrap(),
            "--with-local-slm",
            "--no-autostart-slm",
            "--format",
            "json",
        ],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut deg_out,
        &mut deg_err,
    );
    assert_eq!(deg_code, ExitCode::SUCCESS);
    let deg_rep: serde_json::Value = serde_json::from_slice(&deg_out).unwrap();
    assert_eq!(deg_rep["slm_status"], "DEGRADED (xhigh)");
    assert!(deg_rep["summary"]["rattle_diagnostics"].as_u64().unwrap() >= 1);
}

#[test]
fn standalone_report_surfaces_arch_warnings_and_enum_hotspots() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"gov_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "src/lib.rs",
            "pub mod mode;\npub mod caller_a;\npub mod caller_b;\nfn internal(x: i32) -> i32 { x + 1 }\npub fn forward(x: i32) -> i32 { internal(x) }\npub fn shared() -> std::sync::Arc<std::sync::Mutex<i32>> { std::sync::Arc::new(std::sync::Mutex::new(0)) }\n",
        ),
        ("src/mode.rs", "pub enum Mode { A, B }\n"),
        (
            "src/caller_a.rs",
            "use crate::mode::Mode;\npub fn is_a(m: Mode) -> bool { match m { Mode::A => true, Mode::B => false } }\n",
        ),
        (
            "src/caller_b.rs",
            "use crate::mode::Mode;\npub fn code(m: Mode) -> i32 { match m { Mode::A => 1, Mode::B => 2 } }\n",
        ),
    ];
    for (p, body) in files {
        write_file(root, p, body);
    }
    let before = list_rel_files(root);
    let run_fmt = |fmt: &str| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = [
            "archgate",
            "--stateless",
            "report",
            root.to_str().unwrap(),
            "--format",
            fmt,
        ];
        let code = archgate::cli::run_with_io(
            args,
            std::io::Cursor::new(Vec::<u8>::new()),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={}",
            String::from_utf8_lossy(&err)
        );
        out
    };
    let rep: serde_json::Value = serde_json::from_slice(&run_fmt("json")).unwrap();
    let warn_rules: BTreeSet<&str> = rep["architecture_warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["rule_id"].as_str())
        .collect();
    let hs = &rep["enum_branching_hotspots"][0];
    assert!(
        warn_rules.contains("ARCH-WARN-PASSTHROUGH")
            && warn_rules.contains("ARCH-WARN-BOUNDARY-SYNC")
            && hs["enum_name"] == "Mode"
            && hs["distinct_files"] == 2
            && rep["summary"]["arch_warnings"].as_u64() == Some(warn_rules.len() as u64),
        "rep={rep}"
    );
    let md = String::from_utf8(run_fmt("markdown")).unwrap();
    assert!(
        md.contains("Top External Enum Branching Hotspots") && md.contains("ARCH-WARN-PASSTHROUGH"),
        "md={md}"
    );
    assert_eq!(list_rel_files(root), before);
}

#[test]
fn standalone_report_dedups_expired_waivers_and_renders_text() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"gov_exp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "boundaries.toml",
            "[[waivers]]\nid = \"W-EXP\"\nrule = \"ARCH-WARN-PASSTHROUGH\"\nscope = \"src/lib.rs\"\nreason = \"old\"\nexpires = \"2020-01-01\"\n",
        ),
        (
            "src/lib.rs",
            "pub mod mode;\npub mod caller;\nfn inner(x: i32) -> i32 { x + 1 }\npub fn fwd(x: i32) -> i32 { inner(x) }\n",
        ),
        ("src/mode.rs", "pub enum Mode { A, B }\n"),
        (
            "src/caller.rs",
            "use crate::mode::Mode;\npub fn code(m: Mode) -> i32 { match m { Mode::A => 1, Mode::B => 2 } }\n",
        ),
    ];
    for (p, body) in files {
        write_file(root, p, body);
    }
    let run_fmt = |fmt: &str| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = [
            "archgate",
            "--stateless",
            "report",
            root.to_str().unwrap(),
            "--format",
            fmt,
        ];
        let code = archgate::cli::run_with_io(
            args,
            std::io::Cursor::new(Vec::<u8>::new()),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr={}",
            String::from_utf8_lossy(&err)
        );
        out
    };
    let rep: serde_json::Value = serde_json::from_slice(&run_fmt("json")).unwrap();
    let expired = rep["boundary_violations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["rule_id"] == "WAIVER-EXPIRED")
        .count();
    let has_cat = rep["top_files"].as_array().unwrap().iter().any(|f| {
        f["categories"]
            .as_array()
            .is_some_and(|c| c.iter().any(|x| x == "arch-warn"))
    });
    assert!(expired == 1 && has_cat, "rep={rep}");
    let txt = String::from_utf8(run_fmt("text")).unwrap();
    assert!(
        txt.contains("arch_warns=")
            && txt.contains("[ARCH-WARN:ARCH-WARN-PASSTHROUGH]")
            && txt.contains("ENUM-HOTSPOT Mode"),
        "txt={txt}"
    );
}

#[test]
fn stateless_review_writes_zero_fail_logs_on_tier0_failure() {
    use std::fmt::Write as _;

    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"sl_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    let mut src = String::new();
    for i in 0..15 {
        writeln!(src, "#[allow(dead_code)] pub fn f{i}() {{}}").unwrap();
    }
    write_file(tmp.path(), "src/lib.rs", &src);
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@example.com"],
        vec!["config", "user.name", "t"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        let st = std::process::Command::new("git")
            .args(&args)
            .current_dir(tmp.path())
            .status()
            .unwrap();
        assert!(st.success());
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = archgate::cli::run_with_io(
        [
            "archgate",
            "--stateless",
            "--root",
            tmp.path().to_str().unwrap(),
            "review",
            "--skip-mutants",
        ],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        ExitCode::from(10),
        "stderr={}",
        String::from_utf8_lossy(&err)
    );
    let stdout = String::from_utf8(out).unwrap();
    assert!(
        stdout.contains("omitted in stateless mode"),
        "stdout={stdout}"
    );
    assert!(!tmp.path().join(".rattle-gate").exists());
}
