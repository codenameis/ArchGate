use std::path::Path;

use tempfile::TempDir;

use archgate::guard::reconstruct_pre_edit;
use archgate::policy::{
    CargoLockError, PackageTargetSummary, PolicyError, PolicyMode, ProtectedPathKind, ZoneProfile,
    check_cargo_toml_lock, classify_protected_path, is_banned_filename, is_protected_path,
    is_runtime_artifact, load_or_synthesize_policy, parse_boundaries_toml,
};
use archgate::workspace::{
    AgentEnv, LockPolicyFlags, PrivilegedAction, WorkspaceError, WorkspacePaths,
};

use crate::fixtures::write_file;

#[test]
fn explicit_missing_config_fails_and_absent_boundaries_synthesizes_zero_config() {
    let tmp = TempDir::new().unwrap();
    let missing_cfg = tmp.path().join("explicit_missing.toml");
    let default_cfg = tmp.path().join("boundaries.toml");
    let pkgs = vec![
        PackageTargetSummary {
            name: "core_lib".to_owned(),
            has_lib_or_proc_macro: true,
        },
        PackageTargetSummary {
            name: "cli_bin".to_owned(),
            has_lib_or_proc_macro: false,
        },
    ];

    let err = load_or_synthesize_policy(Some(&missing_cfg), &default_cfg, &pkgs).unwrap_err();
    assert!(matches!(err, PolicyError::MissingExplicitConfig(_)));

    let zero = load_or_synthesize_policy(None, &default_cfg, &pkgs).unwrap();
    assert_eq!(zero.policy_mode, PolicyMode::ZeroConfig);
    assert!(zero.allow_prelude_glob);
    assert_eq!(zero.receipt_extra_globs, vec!["templates/**"]);
    assert_eq!(zero.zones[0].profile, ZoneProfile::Application);
    assert_eq!(zero.zones[1].profile, ZoneProfile::AppShell);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_toml = std::fs::read_to_string(repo_root.join("boundaries.toml")).unwrap();
    let parsed = parse_boundaries_toml(&repo_toml).unwrap();
    assert_eq!(parsed.policy_mode, PolicyMode::Explicit);
    assert_eq!(parsed.zones.len(), 5);
}

#[test]
fn non_existent_path_jail_blocks_escape_and_resolves_symlinks_and_junctions() {
    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write_file(tmp.path(), "clippy.toml", "too-many-lines-threshold = 80\n");
    write_file(outside.path(), "secret.txt", "secret\n");
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

    let esc1 = paths.resolve_jailed_path(Path::new("../../etc/passwd"));
    assert!(matches!(esc1, Err(WorkspaceError::PathEscape(_))));
    let esc2 = paths.resolve_jailed_path(Path::new("new_dir/../../../etc/passwd"));
    assert!(matches!(esc2, Err(WorkspaceError::PathEscape(_))));
    let future = paths
        .resolve_jailed_path(Path::new("src/new_sub/module.rs"))
        .unwrap();
    assert_eq!(future, "src/new_sub/module.rs");

    #[cfg(unix)]
    {
        let link = tmp.path().join("innocent.txt");
        std::os::unix::fs::symlink(tmp.path().join("clippy.toml"), &link).unwrap();
        let resolved = paths
            .resolve_jailed_path(Path::new("innocent.txt"))
            .unwrap();
        assert_eq!(resolved, "clippy.toml");
        assert!(is_protected_path(&resolved));
    }

    #[cfg(windows)]
    {
        let innocent_file = tmp.path().join("innocent.txt");
        if std::os::windows::fs::symlink_file(tmp.path().join("clippy.toml"), &innocent_file)
            .is_ok()
        {
            let resolved = paths
                .resolve_jailed_path(Path::new("innocent.txt"))
                .unwrap();
            assert_eq!(resolved, "clippy.toml");
            assert!(is_protected_path(&resolved));
        }

        let junction_in = tmp.path().join("innocent_dir");
        let junction_out = tmp.path().join("escape_dir");
        let mk_in = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_in.to_string_lossy(),
                &paths.root.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(mk_in.status.success());
        let outside_canon = std::fs::canonicalize(outside.path()).unwrap();
        let mk_out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_out.to_string_lossy(),
                &outside_canon.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(mk_out.status.success());

        let resolved_junc = paths
            .resolve_jailed_path(Path::new("innocent_dir/clippy.toml"))
            .unwrap();
        assert_eq!(resolved_junc, "clippy.toml");
        assert!(is_protected_path(&resolved_junc));

        let esc_junc = paths.resolve_jailed_path(Path::new("escape_dir/future_secret.txt"));
        assert!(matches!(esc_junc, Err(WorkspaceError::PathEscape(_))));
    }
}

#[test]
fn pre_edit_reconstructor_handles_valid_modes_and_fails_closed() {
    let overwrite = reconstruct_pre_edit(
        r#"{"file_path":"src/a.rs","content":"fn main() {}\n"}"#,
        None,
    )
    .unwrap();
    assert_eq!(overwrite.raw_path, "src/a.rs");
    assert_eq!(overwrite.after_content, "fn main() {}\n");

    let single = reconstruct_pre_edit(
        r#"{"path":"src/a.rs","old_string":"alpha","new_string":"beta"}"#,
        Some("let x = alpha;"),
    )
    .unwrap();
    assert_eq!(single.after_content, "let x = beta;");

    let seq = reconstruct_pre_edit(
        r#"{"file_path":"src/a.rs","edits":[{"old_string":"a","new_string":"b","replace_all":true},{"old_string":"b x","new_string":"c x"}]}"#,
        Some("a x a"),
    )
    .unwrap();
    assert_eq!(seq.after_content, "c x b");

    for bad in [
        r"{bad json",
        r#"{"content":"x"}"#,
        r#"{"file_path":"a.rs","patch":"diff"}"#,
        r#"{"file_path":"a.rs","edits":[]}"#,
        r#"{"file_path":"a.rs","old_string":"missing","new_string":"x"}"#,
        r#"{"file_path":"a.rs","old_string":"dup","new_string":"x"}"#,
    ] {
        let err = reconstruct_pre_edit(bad, Some("dup and dup")).unwrap_err();
        assert!(err.to_string().contains("HOOK_PAYLOAD_INVALID"));
    }
}

#[test]
fn cargo_toml_structural_lock_enforces_locked_sections_and_allows_metadata() {
    let base = r#"
[package]
name = "demo"
version = "0.1.0"
edition = "2024"
description = "before"

[lib]
path = "src/lib.rs"

[[bin]]
name = "demo"
path = "src/main.rs"

[dependencies]
serde = "1"

[lints.rust]
unsafe_code = "deny"
"#;

    let new_manifest_err = check_cargo_toml_lock(None, base).unwrap_err();
    assert!(matches!(
        new_manifest_err,
        CargoLockError::NewManifestBlocked
    ));

    let desc_only = base.replace("description = \"before\"", "description = \"after\"");
    assert!(check_cargo_toml_lock(Some(base), &desc_only).is_ok());

    let target_dep = format!("{base}\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n");
    let pkg_build = base.replace(
        "edition = \"2024\"",
        "edition = \"2024\"\nbuild = \"build.rs\"",
    );
    let pkg_autotests = base.replace(
        "edition = \"2024\"",
        "edition = \"2024\"\nautotests = false",
    );
    let bin_test_false = base.replace(
        "path = \"src/main.rs\"",
        "path = \"src/main.rs\"\ntest = false",
    );
    let lints_change = base.replace("unsafe_code = \"deny\"", "unsafe_code = \"warn\"");

    for mutated in [
        target_dep,
        pkg_build,
        pkg_autotests,
        bin_test_false,
        lints_change,
    ] {
        let err = check_cargo_toml_lock(Some(base), &mutated).unwrap_err();
        assert!(matches!(err, CargoLockError::LockedSectionsChanged(_)));
    }
}

#[test]
fn agent_env_protected_paths_and_banned_filenames_are_enforced() {
    let agent = AgentEnv::new(true);
    let locks = agent.effective_locks(LockPolicyFlags {
        lock_tests: false,
        lock_config: false,
    });
    assert!(locks.lock_tests);
    assert!(locks.lock_config);
    assert!(
        agent
            .check_privileged_action(PrivilegedAction::UnlockConfig)
            .is_err()
    );
    assert!(
        agent
            .check_privileged_action(PrivilegedAction::SnapshotUpdate)
            .is_err()
    );
    assert!(
        agent
            .check_privileged_action(PrivilegedAction::WriteBaseline)
            .is_err()
    );

    assert!(is_protected_path(".archgate/ast_cache.json"));
    assert!(is_runtime_artifact(".archgate/verified_receipt.json"));
    assert_eq!(
        classify_protected_path(".agents/.state/scope_contract.json"),
        ProtectedPathKind::ConditionalAgentState
    );
    assert_eq!(
        classify_protected_path(".agents/rules/x.md"),
        ProtectedPathKind::Protected
    );
    assert!(is_protected_path("crates/sub/build.rs"));
    assert!(is_banned_filename("src/sub/mod.rs"));
    assert!(is_banned_filename("src/sub/helpers.rs"));
    assert!(!is_banned_filename("src/sub/rules.rs"));
}
