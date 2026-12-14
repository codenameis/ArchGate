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
