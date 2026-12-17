use std::collections::BTreeSet;

use tempfile::TempDir;

use archgate::vcs::{
    GitMode, VcsBackend, VcsError, dirty_packages_and_rdeps, probe_vcs, save_nogit_snapshot,
};
use archgate::workspace::WorkspacePaths;

use crate::fixtures::{file_sha256, make_temp_crate, run_git, write_file};

#[test]
fn git_worktree_unborn_head_and_nogit_fallbacks_work() {
    let unborn_dir = make_temp_crate(
        "unborn_demo",
        &[("src/lib.rs", "pub fn a() -> i32 { 1 }\n")],
    );
    run_git(unborn_dir.path(), &["init"]);
    let unborn_paths = WorkspacePaths::new(unborn_dir.path(), None).unwrap();
    assert_eq!(unborn_paths.read_head_oid().unwrap(), "unborn");
    let unborn_vcs = probe_vcs(&unborn_paths, GitMode::Auto).unwrap();
    assert!(matches!(&unborn_vcs, VcsBackend::Git(env) if env.is_unborn));
    assert!(
        unborn_vcs
            .head_file_contents(&unborn_paths, "src/lib.rs")
            .unwrap()
            .is_none()
    );
    let unborn_diff = unborn_vcs.unified_diff(&unborn_paths).unwrap();
    assert!(unborn_diff.contains("b/src/lib.rs"));

    let main_repo = make_temp_crate("wt_demo", &[("src/lib.rs", "pub fn b() -> i32 { 2 }\n")]);
    run_git(main_repo.path(), &["init"]);
    run_git(main_repo.path(), &["add", "."]);
    run_git(main_repo.path(), &["commit", "-m", "init"]);
    let head_oid = run_git(main_repo.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    run_git(main_repo.path(), &["pack-refs", "--all"]);

    let wt_sim = TempDir::new().unwrap();
    let wt_gitdir = main_repo.path().join(".git/worktrees/sim_wt");
    std::fs::create_dir_all(&wt_gitdir).unwrap();
    write_file(&wt_gitdir, "HEAD", "ref: refs/heads/packed_branch\n");
    write_file(&wt_gitdir, "commondir", "../..\n");
    write_file(
        main_repo.path(),
        ".git/packed-refs",
        &format!("{head_oid} refs/heads/packed_branch\n"),
    );
    write_file(
        wt_sim.path(),
        ".git",
        &format!("gitdir: {}\n", wt_gitdir.display()),
    );
    let wt_paths = WorkspacePaths::new(wt_sim.path(), None).unwrap();
    assert_eq!(wt_paths.read_head_oid().unwrap(), head_oid);

    let nogit_dir = make_temp_crate(
        "nogit_demo",
        &[
            ("src/lib.rs", "pub fn c() -> i32 { 1 }\n"),
            ("src/old.rs", "pub fn old() {}\n"),
        ],
    );
    let nogit_paths = WorkspacePaths::new(nogit_dir.path(), None).unwrap();
    assert_eq!(nogit_paths.read_head_oid().unwrap(), "nogit");
    assert!(matches!(
        probe_vcs(&nogit_paths, GitMode::On),
        Err(VcsError::GitRequired)
    ));
    let nogit_vcs = probe_vcs(&nogit_paths, GitMode::Auto).unwrap();
    assert_eq!(nogit_vcs, VcsBackend::NoGit);
    save_nogit_snapshot(&nogit_paths).unwrap();
    write_file(nogit_dir.path(), "src/lib.rs", "pub fn c() -> i32 { 2 }\n");
    std::fs::remove_file(nogit_dir.path().join("src/old.rs")).unwrap();
    let dirty = nogit_vcs.dirty_files(&nogit_paths).unwrap();
    assert_eq!(
        dirty,
        BTreeSet::from(["src/lib.rs".to_owned(), "src/old.rs".to_owned()])
    );
    assert_eq!(
        nogit_vcs
            .head_file_contents(&nogit_paths, "src/lib.rs")
            .unwrap()
            .as_deref(),
        Some("pub fn c() -> i32 { 1 }\n")
    );
    let nogit_diff = nogit_vcs.unified_diff(&nogit_paths).unwrap();
    assert!(nogit_diff.contains("a/src/lib.rs"));
    assert!(nogit_diff.contains("b/src/lib.rs"));
    assert!(nogit_diff.contains("-pub fn c() -> i32 { 1 }"));
    assert!(nogit_diff.contains("+pub fn c() -> i32 { 2 }"));
}

#[test]
fn git_index_is_unpolluted_and_runtime_artifacts_are_isolated_from_vcs_and_tree_sha() {
    let repo = make_temp_crate(
        "isolation_demo",
        &[
            ("src/lib.rs", "pub fn base() -> i32 { 1 }\n"),
            ("templates/sample.tmpl", "v1\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    write_file(
        repo.path(),
        "src/untracked.rs",
        "pub fn extra() -> i32 { 2 }\n",
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let vcs = probe_vcs(&paths, GitMode::On).unwrap();

    let index_path = repo.path().join(".git/index");
    let index_before = file_sha256(&index_path);
    let diff1 = vcs.unified_diff(&paths).unwrap();
    let index_after = file_sha256(&index_path);
    assert_eq!(index_before, index_after);
    assert!(diff1.contains("b/src/untracked.rs"));

    let globs = vec!["templates/**".to_owned()];
    let tree_before = paths.compute_tree_sha256(&globs).unwrap();

    write_file(repo.path(), ".archgate/ast_cache.json", "{}\n");
    write_file(repo.path(), ".archgate/last_fail.log", "fail\n");
    write_file(repo.path(), ".archgate/stop_state.json", "{}\n");
    write_file(repo.path(), ".archgate/verified_receipt.json", "{}\n");
    write_file(repo.path(), "target/debug/out.rs", "fn gen() {}\n");

    let dirty = vcs.dirty_files(&paths).unwrap();
    assert_eq!(dirty, BTreeSet::from(["src/untracked.rs".to_owned()]));
    let diff2 = vcs.unified_diff(&paths).unwrap();
    assert!(!diff2.contains(".archgate/"));
    assert!(!diff2.contains("target/"));

    let tree_after_runtime = paths.compute_tree_sha256(&globs).unwrap();
    assert_eq!(tree_before, tree_after_runtime);

    write_file(repo.path(), "templates/sample.tmpl", "v2\n");
    let tree_after_template = paths.compute_tree_sha256(&globs).unwrap();
    assert_ne!(tree_before, tree_after_template);
}

#[test]
fn dirty_packages_and_transitive_dev_rdeps_are_computed() {
    let ws = TempDir::new().unwrap();
    write_file(
        ws.path(),
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\", \"crates/b\", \"crates/c\"]\n",
    );
    write_file(
        ws.path(),
        "crates/a/Cargo.toml",
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(ws.path(), "crates/a/src/lib.rs", "pub fn a() {}\n");
    write_file(
        ws.path(),
        "crates/b/Cargo.toml",
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\npkg_a = { path = \"../a\" }\n",
    );
    write_file(ws.path(), "crates/b/src/lib.rs", "pub fn b() {}\n");
    write_file(
        ws.path(),
        "crates/c/Cargo.toml",
        "[package]\nname = \"pkg_c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dev-dependencies]\npkg_b = { path = \"../b\" }\n",
    );
    write_file(ws.path(), "crates/c/src/lib.rs", "pub fn c() {}\n");

    let paths = WorkspacePaths::new(ws.path(), None).unwrap();
    let res = dirty_packages_and_rdeps(&paths, &BTreeSet::from(["crates/a/src/lib.rs".to_owned()]))
        .unwrap();
    assert_eq!(res.dirty_pkgs, BTreeSet::from(["pkg_a".to_owned()]));
    assert_eq!(
        res.transitive_workspace_rdeps,
        BTreeSet::from(["pkg_b".to_owned(), "pkg_c".to_owned()])
    );
}

#[test]
fn w1_receipt_tree_sha256_and_changed_predicate_track_protected_configs() {
    use archgate::workspace::{has_receipt_tracked_change, write_bytes_atomic};

    let tmp = make_temp_crate("w1_receipt_cfgs", &[("src/lib.rs", "pub fn ok() {}\n")]);
    write_file(tmp.path(), "clippy.toml", "too-many-lines-threshold = 80\n");
    write_file(tmp.path(), ".cargo/config.toml", "[net]\noffline = true\n");
    write_file(tmp.path(), ".archgate/baseline.json", "{\"version\":2}\n");

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let globs = vec!["templates/**".to_owned()];
    let sha_base = paths.compute_tree_sha256(&globs).unwrap();

    write_file(tmp.path(), "clippy.toml", "too-many-lines-threshold = 40\n");
    let sha_clippy = paths.compute_tree_sha256(&globs).unwrap();
    assert_ne!(sha_base, sha_clippy);

    write_file(tmp.path(), ".cargo/config.toml", "[net]\noffline = false\n");
    let sha_cargo_cfg = paths.compute_tree_sha256(&globs).unwrap();
    assert_ne!(sha_clippy, sha_cargo_cfg);

    write_bytes_atomic(
        &paths.baseline,
        br#"{"version":2,"boundary":{"ARCH-001:banned_filename::src/utils.rs":1}}"#,
    )
    .unwrap();
    let sha_baseline = paths.compute_tree_sha256(&globs).unwrap();
    assert_ne!(sha_cargo_cfg, sha_baseline);

    for path in [
        "Clippy.toml",
        ".\\.cargo\\config.toml",
        ".archgate/baseline.json",
        "DENY.TOML",
    ] {
        assert!(
            has_receipt_tracked_change(&BTreeSet::from([path.to_owned()]), &globs).unwrap(),
            "expected tracked receipt change for {path}"
        );
    }
    assert!(
        !has_receipt_tracked_change(&BTreeSet::from(["README.md".to_owned()]), &globs).unwrap()
    );
}

#[test]
fn w1_stop_hook_enforces_scope_contract_when_gt_5_dirty_files() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname=\"w1_stop_scope\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
    );
    for i in 0..6 {
        write_file(
            tmp.path(),
            &format!("src/f{i}.rs"),
            &format!("pub fn f{i}() -> i32 {{\n    {i}\n}}\n"),
        );
    }
    write_file(
        tmp.path(),
        "src/lib.rs",
        "pub mod f0;\npub mod f1;\npub mod f2;\npub mod f3;\npub mod f4;\npub mod f5;\n",
    );
    write_file(
        tmp.path(),
        ".gitignore",
        "target/\n.archgate/\n.agents/.state/\n",
    );
    write_file(tmp.path(), ".agents/hooks.json", "{}\n");
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(tmp.path())
            .output()
            .is_ok_and(|o| o.status.success())
    );
    run_git(tmp.path(), &["init"]);
    run_git(tmp.path(), &["add", "."]);
    run_git(tmp.path(), &["commit", "-m", "base"]);

    for i in 0..6 {
        let val = i + 10;
        write_file(
            tmp.path(),
            &format!("src/f{i}.rs"),
            &format!("pub fn f{i}() -> i32 {{\n    {val}\n}}\n"),
        );
    }
    let verify_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .arg("--root")
        .arg(tmp.path())
        .args(["verify", "--workspace"])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "out={} err={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let stop_out = Command::new(env!("CARGO_BIN_EXE_archgate"))
        .arg("--root")
        .arg(tmp.path())
        .args(["hook", "stop"])
        .output()
        .unwrap();
    assert_eq!(stop_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stop_out.stderr).contains("[BLOCK:SCOPE-001]"));
}

#[test]
fn w1_audit_ratchet_before_truncate_and_count_map() {
    use archgate::audit::{AuditBaselineMode, AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::workspace::AgentEnv;

    let legacy_src = concat!(
        "#",
        "[allow(dead_code)]\nfn a() {}\n",
        "#",
        "[allow(dead_code)]\nfn b() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g1() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g2() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g3() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g4() {}\n",
    );
    let tmp = make_temp_crate(
        "w1_ratchet_trunc",
        &[
            ("src/lib.rs", "pub mod legacy;\npub mod z_second;\n"),
            ("src/legacy.rs", legacy_src),
            (
                "src/z_second.rs",
                concat!("#", "[allow(dead_code)]\nfn z() {}\n"),
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let base_opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        max_hygiene: 1,
        ..AuditOptions::default()
    };

    run_audit(
        &paths,
        &AuditOptions {
            baseline_mode: AuditBaselineMode::Write,
            unlock_config: true,
            agent_env: AgentEnv::new(false),
            ..base_opts.clone()
        },
    )
    .unwrap();

    let diff_opts = AuditOptions {
        baseline_mode: AuditBaselineMode::Diff,
        agent_env: AgentEnv::new(true),
        ..base_opts
    };
    let clean = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(clean.report.ratchet.as_ref().unwrap().new_count, 0);
    assert_eq!(clean.report.hygiene.len(), 0);

    write_file(
        tmp.path(),
        "src/legacy.rs",
        concat!(
            "#",
            "[allow(dead_code)]\nfn a() {}\n",
            "#",
            "[allow(unused_variables)]\nfn b() {}\n"
        ),
    );
    let swapped = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(swapped.exit_code, 1);
    assert_eq!(swapped.report.hygiene.len(), 1);
    assert!(
        swapped.report.hygiene[0]
            .symbol
            .contains("allow:unused_variables")
    );
}

#[test]
fn w2_parent_child_exempt_and_sibling_cycle_blocked() {
    use archgate::boundary::{BoundaryMode, BoundaryOptions, ScopeEnforce, run_boundary};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let tmp = make_temp_crate(
        "parent_child_vs_siblings",
        &[
            ("src/lib.rs", "pub mod paint;\npub mod parent;\n"),
            (
                "src/paint.rs",
                "pub mod overlay;\npub struct PaintState;\npub fn draw() { overlay::render(); }\n",
            ),
            (
                "src/paint/overlay.rs",
                "use super::PaintState;\npub fn render() -> PaintState { PaintState }\n",
            ),
            ("src/parent.rs", "pub mod sib_a;\npub mod sib_b;\n"),
            (
                "src/parent/sib_a.rs",
                "use super::sib_b::SibB;\npub struct SibA;\npub fn a() -> SibB { SibB }\n",
            ),
            (
                "src/parent/sib_b.rs",
                "use super::sib_a::SibA;\npub struct SibB;\npub fn b() -> SibA { SibA }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        scope: ScopeEnforce::Off,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };
    let res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 1);
    assert!(
        !res.violations
            .iter()
            .any(|d| d.rule_id == "ARCH-002" && d.file.contains("paint")),
        "parent-child paint back-edge should be exempt: {:?}",
        res.violations
    );
    assert!(
        res.violations
            .iter()
            .any(|d| d.rule_id == "ARCH-002" && d.file.contains("sib_")),
        "sibling cycle must still trigger ARCH-002: {:?}",
        res.violations
    );
}

#[test]
fn w2_indirect_child_external_parent_cycle_triggers_arch002() {
    use archgate::boundary::{BoundaryMode, BoundaryOptions, ScopeEnforce, run_boundary};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let indirect = make_temp_crate(
        "indirect_parent_child_cycle",
        &[
            ("src/lib.rs", "pub mod parent;\npub mod other;\n"),
            (
                "src/parent.rs",
                "pub mod child;\npub struct ParentVal;\npub fn p() -> usize { child::c() }\n",
            ),
            (
                "src/parent/child.rs",
                "pub fn c() -> usize { crate::other::o() }\n",
            ),
            (
                "src/other.rs",
                "use crate::parent::ParentVal;\npub fn o() -> usize { let _ = ParentVal; 1 }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(indirect.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        scope: ScopeEnforce::Off,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };
    let res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 1);
    assert!(res.violations.iter().any(|d| d.rule_id == "ARCH-002"));
}

#[test]
fn w2_diff_mode_catches_arch002_when_any_cycle_member_dirty() {
    use archgate::boundary::{BoundaryMode, BoundaryOptions, ScopeEnforce, run_boundary};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let a_orig = "use crate::b::B;\npub struct A;\npub fn fa() -> B { B }\n";
    let b_orig = "use crate::a::A;\npub struct B;\npub fn fb() -> A { A }\n";
    let repo = make_temp_crate(
        "diff_cycle_scope",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\n"),
            ("src/a.rs", a_orig),
            ("src/b.rs", b_orig),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base cycle"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let diff_opts = BoundaryOptions {
        mode: BoundaryMode::Diff,
        scope: ScopeEnforce::Off,
        git_mode: GitMode::On,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };

    write_file(repo.path(), "src/a.rs", &format!("{a_orig}\n// dirty a\n"));
    let res_a = run_boundary(&paths, &diff_opts).unwrap();
    assert_eq!(res_a.exit_code, 1, "expected ARCH-002 when only a is dirty");
    assert!(res_a.violations.iter().any(|d| d.rule_id == "ARCH-002"));

    write_file(repo.path(), "src/a.rs", a_orig);
    write_file(repo.path(), "src/b.rs", &format!("{b_orig}\n// dirty b\n"));
    let res_b = run_boundary(&paths, &diff_opts).unwrap();
    assert_eq!(res_b.exit_code, 1, "expected ARCH-002 when only b is dirty");
    assert!(res_b.violations.iter().any(|d| d.rule_id == "ARCH-002"));
}

#[test]
fn w2_inline_cfg_test_import_zero_zone_violation_and_prod_type_struct_nested_use_caught() {
    use archgate::boundary::{BoundaryMode, BoundaryOptions, ScopeEnforce, run_boundary};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let policy = concat!(
        "[[zones]]\nname = \"L0\"\nprofile = \"application\"\nmodules = [\"svc\"]\nallow_depends_on = []\n",
        "[[zones]]\nname = \"L1\"\nprofile = \"application\"\nmodules = [\"forbidden\"]\nallow_depends_on = [\"L0\"]\n",
    );
    let clean_svc = r"
pub fn helper() -> i32 { 1 }
#[cfg(test)]
mod tests {
    use crate::forbidden::Secret;
    fn read_secret() -> i32 { Secret { v: super::helper() }.v }
    #[test]
    fn inline_test_import_allowed() {
        assert_eq!(read_secret(), 1);
    }
}
";
    let tmp = make_temp_crate(
        "cfg_test_dag_isolation",
        &[
            ("boundaries.toml", policy),
            ("src/lib.rs", "pub mod svc;\npub mod forbidden;\n"),
            ("src/forbidden.rs", "pub struct Secret { pub v: i32 }\n"),
            ("src/svc.rs", clean_svc),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        scope: ScopeEnforce::Off,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };
    let ok_res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(ok_res.exit_code, 0, "{}", ok_res.output);

    for (case_name, bad_svc) in [
        (
            "type_path",
            "pub fn take(s: crate::forbidden::Secret) -> i32 { s.v }\n",
        ),
        (
            "expr_struct",
            "pub fn mk() { let _ = crate::forbidden::Secret { v: 1 }; }\n",
        ),
        (
            "nested_use",
            "pub fn inner() -> usize { use crate::forbidden::Secret; std::mem::size_of::<Secret>() }\n",
        ),
    ] {
        write_file(tmp.path(), "src/svc.rs", bad_svc);
        let bad_res = run_boundary(&paths, &opts).unwrap();
        assert_eq!(bad_res.exit_code, 1, "expected block for {case_name}");
        assert!(
            bad_res
                .violations
                .iter()
                .any(|d| d.rule_id == "ARCH-001" && d.message.contains("svc")),
            "missing zone ARCH-001 for {case_name}: {:?}",
            bad_res.violations
        );
    }
}

#[test]
fn r2_boundary_snapshot_update_refreshes_context_in_single_call() {
    use archgate::boundary::{
        BoundaryMode, BoundaryOptions, ScopeEnforce, SnapshotAction, run_boundary,
    };
    use archgate::vcs::{GitMode, save_nogit_snapshot};
    use archgate::workspace::{AgentEnv, WorkspacePaths};

    let tmp = make_temp_crate(
        "snap_update_once",
        &[("src/lib.rs", "pub fn v() -> i32 { 1 }\n")],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    save_nogit_snapshot(&paths).unwrap();

    let updated = "pub fn v() -> i32 { 2 }\n";
    write_file(tmp.path(), "src/lib.rs", updated);

    let keep_opts = BoundaryOptions {
        mode: BoundaryMode::Diff,
        scope: ScopeEnforce::Off,
        snapshot: SnapshotAction::Keep,
        git_mode: GitMode::Auto,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };
    let keep_res = run_boundary(&paths, &keep_opts).unwrap();
    assert!(keep_res.dirty_files.contains("src/lib.rs"));

    let upd_opts = BoundaryOptions {
        snapshot: SnapshotAction::Update,
        agent_env: AgentEnv::new(false),
        ..keep_opts
    };
    let upd_res = run_boundary(&paths, &upd_opts).unwrap();
    assert_eq!(upd_res.exit_code, 0, "{}", upd_res.output);
    assert!(
        upd_res.dirty_files.is_empty(),
        "expected fresh snapshot context with zero dirty files: {:?}",
        upd_res.dirty_files
    );
    let snap_disk =
        std::fs::read_to_string(tmp.path().join(".archgate/snapshots/src/lib.rs")).unwrap();
    assert_eq!(snap_disk, updated);
}
