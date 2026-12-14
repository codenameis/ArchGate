use archgate::git_history::{
    GitHistoryOptions, GitHistoryStatus, blame_line_age_days, collect_fn_hotspots,
    collect_git_history,
};
use archgate::vcs::GitMode;
use archgate::workspace::WorkspacePaths;

use crate::fixtures::{make_temp_crate, run_git, write_file};

#[test]
fn git_history_skips_bulk_commits_and_counts_head_fn_hotspots() {
    let repo = make_temp_crate(
        "git_hist_demo",
        &[
            (
                "src/hot.rs",
                "pub fn target(x: i32) -> i32 {\n    let v = x + 1;\n    v\n}\n",
            ),
            ("src/other.rs", "pub fn other() -> i32 { 0 }\n"),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "c1"]);

    for step in 2..=5 {
        write_file(
            repo.path(),
            "src/hot.rs",
            &format!("pub fn target(x: i32) -> i32 {{\n    let v = x + {step};\n    v\n}}\n"),
        );
        if step <= 3 {
            write_file(
                repo.path(),
                "src/other.rs",
                &format!("pub fn other() -> i32 {{ {step} }}\n"),
            );
        }
        run_git(repo.path(), &["add", "."]);
        run_git(repo.path(), &["commit", "-m", &format!("c{step}")]);
    }

    for i in 1..=16 {
        write_file(
            repo.path(),
            &format!("src/bulk_{i:02}.rs"),
            &format!("pub fn b{i}() -> i32 {{ {i} }}\n"),
        );
    }
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "bulk formatting 16 files"]);

    write_file(
        repo.path(),
        "src/hot.rs",
        "// uncommitted shift\n// line 2\n// line 3\n// line 4\npub fn target(x: i32) -> i32 {\n    let v = x + 99;\n    v\n}\n",
    );

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = GitHistoryOptions::default();
    let report = collect_git_history(&paths, &opts).unwrap();
    assert_eq!(report.status, GitHistoryStatus::Available);
    assert_eq!(report.skipped_bulk_commits, 1);
    assert!(!report.file_churn.contains_key("src/bulk_01.rs"));
    assert_eq!(report.file_churn.get("src/hot.rs").copied(), Some(5));
    assert!(report.co_changes.iter().any(|p| {
        p.file_a == "src/hot.rs" && p.file_b == "src/other.rs" && p.co_change_count == 3
    }));

    let hotspots = collect_fn_hotspots(&paths, &["src/hot.rs".to_owned()], &opts).unwrap();
    assert_eq!(hotspots.len(), 1);
    assert_eq!(hotspots[0].function, "target");
    assert_eq!(hotspots[0].start_line, 1);
    assert_eq!(hotspots[0].commit_count, 5);
}

#[test]
fn git_blame_age_and_nogit_unborn_fallbacks_work() {
    let repo = make_temp_crate(
        "blame_demo",
        &[("src/lib.rs", "pub fn stable() -> i32 {\n    7\n}\n")],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "init"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let probe = blame_line_age_days(&paths, "src/lib.rs", 2, i64::MAX, GitMode::On)
        .unwrap()
        .unwrap();
    let seven_days = blame_line_age_days(
        &paths,
        "src/lib.rs",
        2,
        probe.author_timestamp + 7 * 86_400 + 123,
        GitMode::On,
    )
    .unwrap()
    .unwrap();
    assert_eq!(seven_days.age_days, 7);

    let unborn = make_temp_crate("unborn_hist", &[("src/lib.rs", "pub fn u() {}\n")]);
    run_git(unborn.path(), &["init"]);
    let unborn_paths = WorkspacePaths::new(unborn.path(), None).unwrap();
    let unborn_hist = collect_git_history(&unborn_paths, &GitHistoryOptions::default()).unwrap();
    assert_eq!(unborn_hist.status, GitHistoryStatus::UnbornHead);
    assert_eq!(
        collect_fn_hotspots(
            &unborn_paths,
            &["src/lib.rs".to_owned()],
            &GitHistoryOptions::default()
        )
        .unwrap(),
        Vec::new()
    );
    assert_eq!(
        blame_line_age_days(&unborn_paths, "src/lib.rs", 1, 1_700_000_000, GitMode::Auto).unwrap(),
        None
    );

    let nogit = make_temp_crate("nogit_hist", &[("src/lib.rs", "pub fn n() {}\n")]);
    let nogit_paths = WorkspacePaths::new(nogit.path(), None).unwrap();
    let nogit_hist = collect_git_history(&nogit_paths, &GitHistoryOptions::default()).unwrap();
    assert_eq!(nogit_hist.status, GitHistoryStatus::NoGit);
    let disabled_hist = collect_git_history(
        &paths,
        &GitHistoryOptions {
            git_mode: GitMode::Off,
            ..GitHistoryOptions::default()
        },
    )
    .unwrap();
    assert_eq!(disabled_hist.status, GitHistoryStatus::Disabled);
}
