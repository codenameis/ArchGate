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
