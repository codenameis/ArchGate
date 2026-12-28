use std::fmt::Write as _;
use std::path::Path;

use tempfile::TempDir;

use archgate::boundary::{
    BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode, ScopeEnforce, SnapshotAction,
    ToolStrictness, run_boundary,
};
use archgate::vcs::GitMode;
use archgate::workspace::{AgentEnv, WorkspacePaths};

use crate::fixtures::{make_temp_crate, run_git, write_file};

fn full_boundary_opts() -> BoundaryOptions {
    BoundaryOptions {
        mode: BoundaryMode::Full,
        max_issues: 12,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: NetworkMode::Offline,
        git_mode: GitMode::Off,
        agent_env: AgentEnv::new(true),
    }
}

#[test]
fn boundary_truncates_at_max_issues_and_writes_full_last_fail_log() {
    let mut fields = String::new();
    for i in 0..20 {
        writeln!(fields, "    pub f{i}: i32,").unwrap();
    }
    let domain_src = format!("pub struct BigEntity {{\n{fields}}}\n");
    let tmp = make_temp_crate(
        "truncate_demo",
        &[
            ("src/lib.rs", "pub mod domain;\n"),
            ("src/domain.rs", &domain_src),
            (
                "boundaries.toml",
                "[[zones]]\nname = \"dom\"\nprofile = \"domain_model\"\nmodules = [\"domain\"]\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();

    assert_eq!(res.exit_code, 1);
    assert_eq!(res.violations.len(), 20);
    assert!(res.violations.iter().all(|d| d.rule_id == "DDD-001"));
    assert_eq!(res.output.lines().count(), 1);

    let parsed: serde_json::Value = serde_json::from_str(res.output.trim()).unwrap();
    assert_eq!(parsed["issues"].as_array().unwrap().len(), 12);
    assert_eq!(parsed["truncated"], 8);
    assert_eq!(parsed["raw"], ".archgate/last_fail.log");

    let log_raw = std::fs::read_to_string(&paths.last_fail_log).unwrap();
    let logged: Vec<serde_json::Value> = serde_json::from_str(&log_raw).unwrap();
    assert_eq!(logged.len(), 20);
}

const ARCH_RULES_BOUNDARIES: &str = r#"
allow_prelude_glob = true
[[zones]]
name = "L2"
profile = "application"
modules = ["guard", "boundary", "parent", "domain"]
allow_depends_on = []
allow_intra_zone = false
[[zones]]
name = "dom"
profile = "domain_model"
modules = ["model"]
allow_depends_on = []
allow_intra_zone = true
"#;

#[test]
fn boundary_enforces_component_dag_cycles_hygiene_and_ironclad() {
    let tmp = make_temp_crate(
        "arch_rules",
        &[
            ("boundaries.toml", ARCH_RULES_BOUNDARIES),
            (
                "src/lib.rs",
                "pub mod boundary;\npub mod guard;\npub mod model;\npub mod parent;\npub mod utils;\n",
            ),
            ("src/boundary.rs", "pub fn api() {}\n"),
            (
                "src/guard.rs",
                "pub mod shell;\npub mod utils;\nuse crate::boundary::api;\nuse rayon::prelude::*;\nuse crate::boundary::*;\npub fn run() { api(); if cfg!(test) {} }\n",
            ),
            ("src/guard/shell.rs", "pub fn sh() {}\n"),
            ("src/guard/utils.rs", "pub fn u() {}\n"),
            ("src/utils.rs", "pub fn bad() {}\n"),
            ("src/ghost.rs", "pub fn orphan() {}\n"),
            (
                "src/parent.rs",
                "pub mod child;\npub mod sib_a;\npub mod sib_b;\n#[path = \"extra.rs\"]\npub mod custom;\npub struct ParentVal;\n",
            ),
            (
                "src/parent/child.rs",
                "use super::ParentVal;\npub fn c() -> ParentVal { ParentVal }\n",
            ),
            (
                "src/parent/sib_a.rs",
                "use super::sib_b::b_val;\npub fn a_val() -> i32 { b_val() }\n",
            ),
            (
                "src/parent/sib_b.rs",
                "use super::sib_a::a_val;\npub fn b_val() -> i32 { a_val() }\n",
            ),
            ("src/parent/extra.rs", "pub fn e() {}\n"),
            (
                "src/model.rs",
                "#![allow(warnings)]\n#[expect(clippy::unwrap_used, reason = \"x\")]\npub struct User { pub id: u64 }\n",
            ),
            ("src/sub/mod.rs", "pub fn legacy() {}\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert_eq!(res.exit_code, 1);

    let msgs: Vec<String> = res
        .violations
        .iter()
        .map(|d| format!("{}:{}:{}", d.rule_id, d.file, d.message))
        .collect();
    let joined = msgs.join("\n");

    assert!(joined.contains("ARCH-001:src/guard.rs:intra-zone dependency `guard -> boundary`"));
    assert!(!joined.contains("rayon::prelude::*"));
    assert!(joined.contains("wildcard glob import `crate::boundary::*`"));
    assert!(!joined.contains("ARCH-002:src/parent/child.rs"));
    assert!(
        joined.contains("ARCH-002:src/parent/sib_a.rs")
            || joined.contains("ARCH-002:src/parent/sib_b.rs")
    );
    assert!(joined.contains("ARCH-001:src/utils.rs"));
    assert!(joined.contains("ARCH-001:src/guard/utils.rs"));
    assert!(joined.contains("ARCH-001:src/sub/mod.rs"));
    assert!(joined.contains("ARCH-001:src/ghost.rs"));
    assert!(joined.contains("ARCH-001:src/parent.rs:#[path ="));
    assert!(joined.contains("SCOPE-002:src/guard.rs"));
    assert!(joined.contains("DDD-001:src/model.rs"));
    assert!(joined.contains("ARCH-001:src/model.rs"));
}

#[test]
fn w2_indirect_parent_child_external_cycle_triggers_arch_002() {
    let indirect_tmp = make_temp_crate(
        "indirect_parent_cycle",
        &[
            ("src/lib.rs", "pub mod other;\npub mod parent;\n"),
            ("src/parent.rs", "pub mod child;\npub struct ParentVal;\n"),
            (
                "src/parent/child.rs",
                "use super::ParentVal;\npub fn c() -> ParentVal { crate::other::bounce(); ParentVal }\n",
            ),
            (
                "src/other.rs",
                "pub fn bounce() { let _ = std::any::type_name::<crate::parent::ParentVal>(); }\n",
            ),
        ],
    );
    let indirect_paths = WorkspacePaths::new(indirect_tmp.path(), None).unwrap();
    let indirect_res = run_boundary(&indirect_paths, &full_boundary_opts()).unwrap();
    assert!(
        indirect_res
            .violations
            .iter()
            .any(|v| v.rule_id == "ARCH-002"),
        "expected indirect cycle parent -> parent::child -> other -> parent: {:?}",
        indirect_res.violations
    );
}

#[test]
fn boundary_enforces_test_lock_on_git_diff_and_allows_tokio_and_rstest() {
    let repo = make_temp_crate(
        "test_lock_boundary",
        &[(
            "src/lib.rs",
            "pub fn f() -> i32 { 1 }\n#[cfg(all(test))]\nmod foo_tests {\n    #[test]\n    fn base() { assert_eq!(super::f(), 1); }\n}\n",
        )],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let diff_opts = BoundaryOptions {
        mode: BoundaryMode::Diff,
        git_mode: GitMode::On,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };

    write_file(
        repo.path(),
        "src/lib.rs",
        "pub fn f() -> i32 { 1 }\n#[cfg(all(test))]\nmod foo_tests {\n    #[test]\n    fn base() { assert_eq!(super::f(), 1); }\n    #[tokio::test]\n    async fn t2() { assert_eq!(super::f(), 1); }\n    #[rstest]\n    fn t3() { assert_eq!(super::f(), 1); }\n}\n",
    );
    let ok_res = run_boundary(&paths, &diff_opts).unwrap();
    assert_eq!(ok_res.exit_code, 0, "unexpected: {}", ok_res.output);

    write_file(repo.path(), "src/lib.rs", "pub fn f() -> i32 { 1 }\n");
    let bad_res = run_boundary(&paths, &diff_opts).unwrap();
    assert_eq!(bad_res.exit_code, 1);
    assert!(bad_res.violations.iter().any(|v| v.rule_id == "SCOPE-002"));
}

#[test]
fn archgate_self_boundary_full_passes_with_zero_violations() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = TempDir::new().unwrap();

    for file in ["Cargo.toml", "Cargo.lock", "boundaries.toml"] {
        let src = manifest_dir.join(file);
        if src.is_file() {
            std::fs::copy(src, tmp.path().join(file)).unwrap();
        }
    }
    for folder in ["src", "tests"] {
        for entry in walkdir::WalkDir::new(manifest_dir.join(folder)) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let rel = entry.path().strip_prefix(manifest_dir).unwrap();
                let dest = tmp.path().join(rel);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                std::fs::copy(entry.path(), dest).unwrap();
            }
        }
    }

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert_eq!(res.exit_code, 0, "self-boundary failed:\n{}", res.output);
    assert_eq!(res.output, "OK\n");
    assert_eq!(res.violations, Vec::new());

    archgate::vcs::save_nogit_snapshot(&paths).unwrap();
    let res_with_baseline = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert_eq!(
        res_with_baseline.exit_code, 0,
        "self-boundary with baseline failed:\n{}",
        res_with_baseline.output
    );
    assert_eq!(res_with_baseline.output, "OK\n");
    assert_eq!(res_with_baseline.violations, Vec::new());
}

#[test]
fn boundary_handles_readme_only_head_and_ignores_runtime_audit_log() {
    let repo = TempDir::new().unwrap();
    write_file(repo.path(), "README.md", "# Demo\n");
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "README.md"]);
    run_git(repo.path(), &["commit", "-m", "initial commit"]);

    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname = \"readme_base\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        repo.path(),
        "src/lib.rs",
        "#[cfg(test)]\nmod tests {\n    use std::num::NonZeroU8;\n    fn helper() -> u8 { NonZeroU8::MIN.get() }\n    #[test]\n    fn it_works() { assert_eq!(helper(), 1); }\n}\n",
    );

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        git_mode: GitMode::On,
        agent_env: AgentEnv::new(true),
        ..BoundaryOptions::default()
    };
    let pre_commit = run_boundary(&paths, &opts).unwrap();
    assert_eq!(pre_commit.exit_code, 0, "{}", pre_commit.output);
    assert_eq!(pre_commit.output, "OK\n");

    write_file(
        repo.path(),
        "clippy.toml",
        "too-many-lines-threshold = 80\n",
    );
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "commit workspace"]);

    write_file(
        repo.path(),
        ".agents/.state/audit_log.jsonl",
        "{\"head_oid\":\"abc\",\"path\":\"src/lib.rs\"}\n",
    );
    let with_log = run_boundary(&paths, &opts).unwrap();
    assert_eq!(with_log.exit_code, 0, "{}", with_log.output);
    assert_eq!(with_log.output, "OK\n");

    write_file(repo.path(), "clippy.toml", "too-many-lines-threshold = 1\n");
    let tampered = run_boundary(&paths, &opts).unwrap();
    assert_eq!(tampered.exit_code, 1);
    assert!(tampered.violations.iter().any(|d| d.rule_id == "SCOPE-003"));
}

#[test]
fn v64_multicrate_module_cycles_isolated_per_crate() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"2\"\n",
    );
    write_file(
        tmp.path(),
        "crates/a/Cargo.toml",
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "crates/a/src/lib.rs",
        "pub mod dom;\npub mod style;\n",
    );
    write_file(
        tmp.path(),
        "crates/a/src/dom.rs",
        "pub fn dom_fn() -> i32 { crate::style::style_val() }\n",
    );
    write_file(
        tmp.path(),
        "crates/a/src/style.rs",
        "pub fn style_val() -> i32 { 1 }\n",
    );
    write_file(
        tmp.path(),
        "crates/b/Cargo.toml",
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        tmp.path(),
        "crates/b/src/lib.rs",
        "pub mod dom;\npub mod style;\n",
    );
    write_file(
        tmp.path(),
        "crates/b/src/style.rs",
        "pub fn b_style() -> i32 { crate::dom::dom_val() }\n",
    );
    write_file(
        tmp.path(),
        "crates/b/src/dom.rs",
        "pub fn dom_val() -> i32 { 2 }\n",
    );

    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = full_boundary_opts();
    let res = run_boundary(&paths, &opts).unwrap();
    assert!(
        !res.violations.iter().any(|v| v.rule_id == "ARCH-002"),
        "phantom cross-crate cycle reported: {:?}",
        res.violations
    );

    write_file(
        tmp.path(),
        "crates/b/src/dom.rs",
        "pub fn dom_val() -> i32 { crate::style::b_style() }\n",
    );
    let cycle_res = run_boundary(&paths, &opts).unwrap();
    assert!(
        cycle_res.violations.iter().any(|v| v.rule_id == "ARCH-002"),
        "real intra-crate cycle not caught: {:?}",
        cycle_res.violations
    );
}

#[test]
fn v64_allow_mod_rs_and_surgical_subkind_waivers() {
    let repo = make_temp_crate(
        "allow_mod_rs_repo",
        &[
            ("src/lib.rs", "pub mod feature;\n"),
            (
                "src/feature/mod.rs",
                "pub mod utils;\npub mod helpers;\npub use utils::*;\n",
            ),
            ("src/feature/utils.rs", "pub fn u() -> i32 { 1 }\n"),
            ("src/feature/helpers.rs", "pub fn h() -> i32 { 2 }\n"),
            (
                "boundaries.toml",
                concat!(
                    "allow_mod_rs = true\n",
                    "[[zones]]\nname = \"app\"\nprofile = \"application\"\nmodules = [\"feature\"]\n",
                    "[[waivers]]\nid = \"w_utils\"\nrule = \"ARCH-001:banned_filename\"\n",
                    "scope = \"src/feature/utils.rs\"\n",
                    "reason = \"legacy util\"\nexpires = \"2099-01-01\"\n",
                ),
            ),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "init"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert!(
        !res.violations
            .iter()
            .any(|v| v.file == "src/feature/mod.rs" && v.message.contains("mod.rs")),
        "mod.rs should be allowed: {:?}",
        res.violations
    );
    assert!(
        !res.violations
            .iter()
            .any(|v| v.file == "src/feature/utils.rs"),
        "utils.rs banned_filename should be waived: {:?}",
        res.violations
    );
    assert!(
        res.violations
            .iter()
            .any(|v| v.file == "src/feature/mod.rs" && v.message.contains("wildcard")),
        "wildcard_glob on mod.rs must NOT be waived: {:?}",
        res.violations
    );
    assert!(
        res.violations
            .iter()
            .any(|v| v.file == "src/feature/helpers.rs"),
        "unwaived helpers.rs must still fail: {:?}",
        res.violations
    );
}

#[test]
fn v64_pre_edit_respects_allow_mod_rs_policy() {
    use archgate::guard::{GuardOptions, run_pre_edit};

    let repo = make_temp_crate(
        "pre_edit_mod_rs",
        &[
            ("src/lib.rs", "pub fn ok() -> i32 { 1 }\n"),
            (
                "boundaries.toml",
                "allow_mod_rs = true\n[[zones]]\nname = \"c\"\nprofile = \"application\"\nmodules = [\"x\"]\n",
            ),
        ],
    );
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "init"]);

    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = GuardOptions {
        agent_env: AgentEnv::new(true),
        ..GuardOptions::default()
    };
    let ok_mod = run_pre_edit(
        &paths,
        r#"{"file_path":"src/new_feat/mod.rs","content":"pub fn a() -> i32 { 1 }\n"}"#,
        &opts,
    );
    assert_eq!(ok_mod.exit_code, 0, "stderr: {}", ok_mod.stderr);
    let blocked_utils = run_pre_edit(
        &paths,
        r#"{"file_path":"src/new_feat/utils.rs","content":"pub fn a() -> i32 { 1 }\n"}"#,
        &opts,
    );
    assert_eq!(blocked_utils.exit_code, 2);

    write_file(
        repo.path(),
        "boundaries.toml",
        "allow_mod_rs = false\n[[zones]]\nname = \"c\"\nprofile = \"application\"\nmodules = [\"x\"]\n",
    );
    let blocked_mod = run_pre_edit(
        &paths,
        r#"{"file_path":"src/new_feat/mod.rs","content":"pub fn a() -> i32 { 1 }\n"}"#,
        &opts,
    );
    assert_eq!(blocked_mod.exit_code, 2);
}

#[test]
fn v65_standalone_disciplined_unsafe_passes_and_attr_bypasses_block() {
    let run_src = |name: &str, src: &str| {
        let tmp = make_temp_crate(name, &[("src/lib.rs", src)]);
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        run_boundary(&paths, &full_boundary_opts()).unwrap()
    };

    let valid_ffi = concat!(
        "#![deny(unsafe_code)]\n",
        "// SAFETY: Called by JVM under C ABI.\n",
        "#[expect(unsafe_code, reason = \"JNI C ABI entrypoint\")]\n",
        "#[unsafe(no_mangle)]\n",
        "pub extern \"system\" fn jni_entry() -> i32 { 7 }\n",
        "/// Read one byte.\n///\n/// # Safety\n/// Caller passes valid ptr.\n",
        "#[expect(unsafe_code, reason = \"FFI pointer read\")]\n",
        "pub unsafe fn read_one(p: *const u8) -> u8 {\n",
        "    // SAFETY: Caller guarantees non-null valid byte.\n",
        "    unsafe { *p }\n",
        "}\n",
    );
    let ok = run_src("v65_valid_ffi", valid_ffi);
    assert_eq!(ok.exit_code, 0, "violations: {:?}", ok.violations);

    for (tag, src, expected_rule) in [
        (
            "missing_reason",
            "pub fn f(p: *const u8) -> u8 {\n    // SAFETY: ptr\n    #[expect(unsafe_code)]\n    unsafe { *p }\n}\n",
            "ARCH-001",
        ),
        (
            "inner_expect",
            "#![expect(unsafe_code, reason = \"crate\")]\npub fn f(p: *const u8) -> u8 { // SAFETY: ptr\n unsafe { *p } }\n",
            "ARCH-001",
        ),
        (
            "allow_unsafe",
            "#[allow(unsafe_code)]\npub fn f(p: *const u8) -> u8 { // SAFETY: ptr\n unsafe { *p } }\n",
            "ARCH-001",
        ),
        (
            "mod_expect",
            "#[expect(unsafe_code, reason = \"mod\")]\nmod inner {\n    pub fn f(p: *const u8) -> u8 { // SAFETY: ptr\n        unsafe { *p }\n    }\n}\n",
            "ARCH-001",
        ),
        (
            "other_tier1_expect",
            "#[expect(clippy::unwrap_used, reason = \"tier1\")]\npub fn f(x: Option<i32>) -> i32 { x.unwrap() }\n",
            "ARCH-001",
        ),
    ] {
        let res = run_src(tag, src);
        assert_eq!(res.exit_code, 1, "expected block for {tag}");
        assert!(
            res.violations.iter().any(|v| v.rule_id == expected_rule),
            "{tag}: {:?}",
            res.violations
        );
    }
}

#[test]
fn v65_standalone_undisciplined_unsafe_usage_blocks() {
    let run_src = |name: &str, src: &str| {
        let tmp = make_temp_crate(name, &[("src/lib.rs", src)]);
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        run_boundary(&paths, &full_boundary_opts()).unwrap()
    };

    for (tag, src) in [
        (
            "missing_comment",
            "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n",
        ),
        (
            "pub_fn_no_header",
            "// SAFETY: valid\n#[expect(unsafe_code, reason = \"ffi\")]\npub unsafe fn f(p: *const u8) -> u8 {\n    // SAFETY: valid\n    unsafe { *p }\n}\n",
        ),
        (
            "pub_trait_no_header",
            "// SAFETY: valid\n#[expect(unsafe_code, reason = \"abi\")]\npub unsafe trait RawAbi {}\n",
        ),
        (
            "direct_op_no_block",
            "/// # Safety\n/// Valid.\npub unsafe fn f(p: *const u8) -> u8 { *p }\n",
        ),
        (
            "multi_ops_block",
            "pub fn f(p: *const u8, q: *const u8) -> u8 {\n    // SAFETY: two reads\n    unsafe { let a = *p; let b = *q; a.wrapping_add(b) }\n}\n",
        ),
    ] {
        let res = run_src(tag, src);
        assert_eq!(res.exit_code, 1, "expected block for {tag}");
        assert!(
            res.violations
                .iter()
                .any(|v| v.rule_id == "ARCH-UNSAFE-001"),
            "{tag}: {:?}",
            res.violations
        );
    }
}

#[test]
fn v65_full_harness_allow_unsafe_false_still_blocks_disciplined_unsafe() {
    let repo = make_temp_crate(
        "v65_full_harness",
        &[
            (
                "boundaries.toml",
                "[[zones]]\nname = \"app\"\nprofile = \"application\"\ncrates = [\"v65_full_harness\"]\nallow_unsafe = false\n",
            ),
            (
                "src/lib.rs",
                concat!(
                    "#![deny(unsafe_code)]\n",
                    "// SAFETY: Called by JVM under C ABI.\n",
                    "#[expect(unsafe_code, reason = \"JNI C ABI entrypoint\")]\n",
                    "#[unsafe(no_mangle)]\n",
                    "pub extern \"system\" fn jni_entry() -> i32 { 7 }\n",
                ),
            ),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert_eq!(res.exit_code, 1);
    assert!(
        res.violations
            .iter()
            .any(|v| v.rule_id == "ARCH-UNSAFE-001")
    );
    assert!(res.violations.iter().any(|v| v.rule_id == "ARCH-001"));
}

#[test]
fn v64_hierarchical_sibling_subtree_cycles_and_inline_super_detected() {
    let repo = make_temp_crate(
        "v64_subtree_cycles",
        &[
            (
                "src/lib.rs",
                "pub mod browser_canvas2d;\npub mod browser_canvas2d_batch;\npub mod browser_events;\npub mod browser_gestures;\npub mod inl_a;\npub mod inl_b;\npub mod clean_parent;\n",
            ),
            (
                "src/browser_canvas2d.rs",
                "pub mod paint_style;\npub fn draw() { super::browser_canvas2d_batch::exec(); }\n",
            ),
            (
                "src/browser_canvas2d/paint_style.rs",
                "pub fn color() -> u32 { 0 }\n",
            ),
            (
                "src/browser_canvas2d_batch.rs",
                "use super::browser_canvas2d::paint_style::color;\npub fn exec() -> u32 { color() }\n",
            ),
            (
                "src/browser_events.rs",
                "pub mod dom_listener;\npub fn bind() { super::browser_gestures::attach(); }\n",
            ),
            ("src/browser_events/dom_listener.rs", "pub fn reg() {}\n"),
            (
                "src/browser_gestures.rs",
                "use super::browser_events::dom_listener::reg;\npub fn attach() { reg(); }\n",
            ),
            (
                "src/inl_a.rs",
                "pub fn a() {}\nmod inner { pub fn call() { super::super::inl_b::b(); } }\npub fn run() { inner::call(); }\n",
            ),
            ("src/inl_b.rs", "pub fn b() { super::inl_a::a(); }\n"),
            (
                "src/clean_parent.rs",
                "pub mod child;\npub fn top() -> u32 { child::val() }\n",
            ),
            ("src/clean_parent/child.rs", "pub fn val() -> u32 { 1 }\n"),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    let cycles: Vec<&str> = res
        .violations
        .iter()
        .filter(|v| v.rule_id == "ARCH-002")
        .map(|v| v.message.as_str())
        .collect();
    assert!(
        cycles
            .iter()
            .any(|m| m.contains("browser_canvas2d") && m.contains("browser_canvas2d_batch")),
        "missing canvas2d subtree cycle: {cycles:?}"
    );
    assert!(
        cycles
            .iter()
            .any(|m| m.contains("browser_events") && m.contains("browser_gestures")),
        "missing events subtree cycle: {cycles:?}"
    );
    assert!(
        cycles
            .iter()
            .any(|m| m.contains("inl_a") && m.contains("inl_b")),
        "missing inline mod super::super cycle: {cycles:?}"
    );
    assert!(
        !cycles.iter().any(|m| m.contains("clean_parent")),
        "parent->child must not report cycle: {cycles:?}"
    );
}

#[test]
fn v64_cfg_any_test_feature_is_not_treated_as_test_only() {
    let repo = make_temp_crate(
        "v64_cfg_any_bypass",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\n"),
            (
                "src/a.rs",
                concat!(
                    "#[cfg(any(test, feature = \"gpu\"))]\n",
                    "use super::b::fb;\n",
                    "pub fn fa() -> i32 { 1 }\n",
                    "#[cfg(any(test, feature = \"gpu\"))]\n",
                    "#",
                    "[allow(dead_code)]\n",
                    "pub fn call_b() -> i32 { fb() }\n",
                ),
            ),
            (
                "src/b.rs",
                concat!(
                    "#[cfg(any(test, feature = \"gpu\"))]\n",
                    "use super::a::fa;\n",
                    "pub fn fb() -> i32 { fa() }\n",
                ),
            ),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_boundary(&paths, &full_boundary_opts()).unwrap();
    assert_eq!(res.exit_code, 1, "{}", res.output);
    assert!(
        res.violations.iter().any(|v| v.rule_id == "ARCH-002"),
        "expected ARCH-002 cycle under cfg(any(test, feature)): {:?}",
        res.violations
    );
    assert!(
        res.violations
            .iter()
            .any(|v| v.rule_id == "ARCH-001" && v.message.contains("allow(dead_code)")),
        "expected ARCH-001 allow violation under cfg(any(test, feature)): {:?}",
        res.violations
    );
    assert!(
        !res.violations
            .iter()
            .any(|v| v.rule_id == "SCOPE-002" && v.message.contains("not(test)")),
        "cfg(any(test, feature)) must not be mislabeled as cfg(not(test)): {:?}",
        res.violations
    );
}
