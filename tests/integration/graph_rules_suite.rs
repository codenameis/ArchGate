use archgate::graph::rules::{
    analyze_helper_shattering, check_append_only_tests, check_fake_tests, check_ironclad,
    check_prod_test_cheating,
};
use archgate::graph::{RuleViolation, analyze_workspace};
use archgate::policy::FileRole;
use archgate::workspace::WorkspacePaths;

use crate::fixtures::{make_temp_crate, write_file};

#[test]
fn dynamic_file_role_transitions_from_test_to_prod_even_on_ast_cache_hit() {
    let tmp = make_temp_crate(
        "role_shift",
        &[
            ("src/lib.rs", "#[cfg(test)]\nmod sub;\n"),
            ("src/sub.rs", "pub fn helper() -> i32 { 42 }\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

    let first = analyze_workspace(&paths).unwrap();
    assert_eq!(first.files["src/lib.rs"].role, FileRole::Prod);
    assert_eq!(first.files["src/sub.rs"].role, FileRole::Test);
    let cache_raw = std::fs::read_to_string(&paths.ast_cache).unwrap();
    assert!(!cache_raw.contains("\"role\""));

    write_file(tmp.path(), "src/lib.rs", "pub mod sub;\n");
    let second = analyze_workspace(&paths).unwrap();
    assert!(second.cache_hits >= 1);
    assert_eq!(second.files["src/sub.rs"].role, FileRole::Prod);
    assert_eq!(
        first.files["src/sub.rs"].sha256,
        second.files["src/sub.rs"].sha256
    );
}

#[test]
fn ghost_unlinked_files_are_detected_and_non_source_dirs_excluded() {
    let tmp = make_temp_crate(
        "ghost_scan",
        &[
            ("src/lib.rs", "pub mod linked;\n"),
            ("src/linked.rs", "pub fn ok() {}\n"),
            ("src/orphan.rs", "pub fn ghost() {}\n"),
            ("templates/t.rs", "pub fn tmpl() {}\n"),
            ("target/gen.rs", "pub fn gen() {}\n"),
            (".archgate/tmp.rs", "pub fn scratch() {}\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();

    assert_eq!(graph.files["src/linked.rs"].role, FileRole::Prod);
    assert_eq!(graph.files["src/orphan.rs"].role, FileRole::Unlinked);
    assert!(!graph.files.contains_key("templates/t.rs"));
    assert!(!graph.files.contains_key("target/gen.rs"));
    assert!(!graph.files.contains_key(".archgate/tmp.rs"));
}

const BASE_TEST_MODULE: &str = r"
#[cfg(test)]
mod ext_tests;

#[cfg(all(test))]
mod tests {
    /// Original doc comment.
    fn fixture(a: i32, b: i32) -> (i32,) {
        assert_eq!(a, a + 0);
        vec![a, b];
        (a,)
    }

    /// Test doc.
    #[test]
    fn existing_works() {
        let v = fixture(1, 2);
        assert_eq!(v, (1,));
    }
}
";

#[test]
fn normalized_append_only_test_lock_allows_commas_docs_and_new_tests() {
    let harmless_after = r"
#[cfg(test)]
mod ext_tests;

#[cfg(all(test))]
mod tests {
    /// Edited doc comment.
    fn fixture(a: i32, b: i32,) -> (i32,) {
        assert_eq!(a, a + 0,);
        vec![a, b,];
        (a,)
    }

    /// Changed test doc.
    #[test]
    fn existing_works() {
        let v = fixture(1, 2,);
        assert_eq!(v, (1,),);
    }

    #[test]
    fn added_std() {
        let val = 2 + 1;
        assert_eq!(val, 3);
    }

    #[tokio::test]
    async fn added_tokio() {
        let val = 5;
        assert!(val > 0);
    }

    #[rstest]
    fn added_rstest() {
        let val = 9;
        assert_eq!(val, 9);
    }
}
";
    let empty: Vec<RuleViolation> = Vec::new();
    assert_eq!(
        check_append_only_tests(BASE_TEST_MODULE, harmless_after, false).unwrap(),
        empty
    );
}

#[test]
fn normalized_append_only_test_lock_blocks_tampering_and_one_tuple_change() {
    let before = BASE_TEST_MODULE;
    let empty: Vec<RuleViolation> = Vec::new();

    let broke_one_tuple = before.replace("(a,)", "(a)");
    assert_ne!(
        check_append_only_tests(before, &broke_one_tuple, false).unwrap(),
        empty
    );

    let deleted_ext = before.replace("#[cfg(test)]\nmod ext_tests;\n", "");
    assert_ne!(
        check_append_only_tests(before, &deleted_ext, false).unwrap(),
        empty
    );

    let edited_helper = before.replace("vec![a, b];", "vec![a];");
    assert_ne!(
        check_append_only_tests(before, &edited_helper, false).unwrap(),
        empty
    );

    let ignored_new = format!(
        "{before}\n#[cfg(all(test))]\nmod extra {{\n    #[test]\n    #[ignore]\n    fn skipped() {{ assert!(1 > 0); }}\n}}\n"
    );
    assert_ne!(
        check_append_only_tests(before, &ignored_new, false).unwrap(),
        empty
    );

    let ignored_existing = before.replace(
        "#[test]\n    fn existing_works",
        "#[test]\n    #[ignore]\n    fn existing_works",
    );
    assert_ne!(
        check_append_only_tests(before, &ignored_existing, false).unwrap(),
        empty
    );
}

#[test]
fn ironclad_and_prod_test_cheating_enforce_tier1_rules() {
    let blocked_samples = [
        r#"#[expect(clippy::unwrap_used, reason = "ok")] fn f() {}"#,
        r#"#[expect(clippy::todo, reason = "wip")] fn f() {}"#,
        r#"#![expect(warnings, reason = "no")] fn f() {}"#,
        r"#[expect(clippy::cast_precision_loss)] fn f() {}",
        r"#[allow(dead_code)] fn f() {}",
        r"#[mutants::skip] fn f() {}",
    ];
    let empty: Vec<RuleViolation> = Vec::new();
    for src in blocked_samples {
        let ast = syn::parse_file(src).unwrap();
        assert_ne!(
            check_ironclad(&ast),
            empty,
            "expected ironclad block for: {src}"
        );
    }

    let allowed_src = r#"#[expect(clippy::cast_precision_loss, reason = "bounded")] fn f(n: u64) -> f64 { n as f64 }"#;
    let allowed_ast = syn::parse_file(allowed_src).unwrap();
    assert_eq!(check_ironclad(&allowed_ast), empty);

    let prod_cheat_src = r"
fn prod_cfg_macro() -> bool {
    if cfg!(test) { return true; }
    false
}
#[cfg(not(test))]
fn prod_only() {}
";
    let prod_ast = syn::parse_file(prod_cheat_src).unwrap();
    assert!(check_prod_test_cheating(&prod_ast).len() >= 2);
}

#[test]
fn fake_tests_are_blocked_and_real_tests_plus_shattering_work() {
    let fake_cases = [
        "#[test] fn empty() {}",
        "#[test] fn try_only() -> Result<(), i32> { f()?; Ok(()) }",
        "#[test] fn const_eq() { assert_eq!(1 + 1, 2); }",
        "#[test] fn const_not_false() { assert!(!false); }",
        "#[test] fn tautology() { let a = 3; assert_eq!(a + 1, a + 1); }",
        "#[test] fn lit_binding() { let ok = true; assert!(ok); }",
        "#[test] fn bare_matches() { let x = Some(1); matches!(x, Some(_)); }",
        "fn check_ok() {} #[test] fn empty_helper() { check_ok(); }",
        "#[test] #[should_panic] fn no_expected() { panic!(\"x\"); }",
        "#[test] #[should_panic(expected = \"\")] fn empty_expected() { panic!(\"x\"); }",
    ];
    let empty: Vec<RuleViolation> = Vec::new();
    for src in fake_cases {
        let ast = syn::parse_file(src).unwrap();
        assert_ne!(
            check_fake_tests(&ast),
            empty,
            "expected fake-test block for: {src}"
        );
    }

    let valid_src = r#"
fn check_positive(v: i32) { assert!(v > 0); }
#[test]
fn real_test() {
    let v = compute();
    assert!(matches!(Some(v), Some(_)));
    check_positive(v);
}
#[test]
#[should_panic(expected = "boom")]
fn panic_test() {
    trigger();
}
"#;
    let valid_ast = syn::parse_file(valid_src).unwrap();
    assert_eq!(check_fake_tests(&valid_ast), empty);

    let shatter_src = r"
struct Foo { val: i32 }
impl Foo {
    fn new(val: i32) -> Self { Self { val } }
    fn val(&self) -> i32 { self.val }
}
fn step1(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 { a + b + c + d + e }
fn step2(x: i32) -> i32 { x + 1 }
fn step3(x: i32) -> i32 { x * 2 }
fn parent(v: i32) -> i32 {
    let x = step1(v, 1, 2, 3, 4);
    let y = step2(x);
    step3(y)
}
";
    let shatter_ast = syn::parse_file(shatter_src).unwrap();
    let metrics = analyze_helper_shattering(&shatter_ast);
    assert_eq!(metrics.len(), 3);
    assert!(
        metrics
            .iter()
            .all(|m| m.chained_in_parent && m.parent_fn == "parent")
    );
    assert!(
        metrics
            .iter()
            .any(|m| m.fn_name == "step1" && m.excessive_params)
    );
}

#[test]
fn self_workspace_has_zero_unlinked_rust_files() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::TempDir::new().unwrap();
    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    write_file(tmp.path(), "Cargo.toml", &cargo_toml);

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
    let graph = analyze_workspace(&paths).unwrap();
    let unlinked: Vec<String> = graph
        .files
        .values()
        .filter(|f| f.role == FileRole::Unlinked)
        .map(|f| f.rel_path.clone())
        .collect();
    assert_eq!(unlinked, Vec::<String>::new());
    assert!(graph.files.contains_key("src/guard/shell.rs"));
    assert!(graph.files.contains_key("tests/integration/main.rs"));
}

#[test]
fn v64_path_attr_in_non_mod_submodule_resolves_prod_and_catches_unsafe() {
    use archgate::boundary::{
        BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode, ScopeEnforce,
        SnapshotAction, ToolStrictness, run_boundary,
    };
    let tmp = make_temp_crate(
        "path_attr_submod",
        &[
            ("src/lib.rs", "pub mod nested;\n"),
            (
                "src/nested.rs",
                "#[path = \"nested_impl.rs\"]\npub mod imp;\npub fn api() -> i32 { imp::val() }\n",
            ),
            (
                "src/nested_impl.rs",
                "pub fn val() -> i32 { unsafe { 7 } }\n",
            ),
            ("src/unlinked_real.rs", "pub fn unused() -> i32 { 0 }\n"),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    assert_eq!(graph.files["src/nested.rs"].role, FileRole::Prod);
    assert_eq!(graph.files["src/nested_impl.rs"].role, FileRole::Prod);
    assert_eq!(graph.files["src/unlinked_real.rs"].role, FileRole::Unlinked);
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        max_issues: 50,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: NetworkMode::Offline,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
    };
    let boundary = run_boundary(&paths, &opts).unwrap();
    assert_eq!(boundary.exit_code, 1);
    assert!(
        boundary
            .violations
            .iter()
            .any(|v| v.rule_id == "ARCH-UNSAFE-001" && v.file.contains("nested_impl.rs"))
    );
}

#[test]
fn v64_fake_test_valid_mut_closure_and_transitive_helpers() {
    use archgate::boundary::{
        BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode, ScopeEnforce,
        SnapshotAction, ToolStrictness, run_boundary,
    };
    let src = concat!(
        "fn rt_bit() -> u8 { 0b101 }\n",
        "#[cfg(test)]\nmod tests {\n",
        "    use super::rt_bit;\n",
        "    fn assert_leaf(v: u8) { assert_eq!(v, 0b101); }\n",
        "    fn verify_mid(v: u8) { assert_leaf(v); }\n",
        "    #[test]\n    fn valid_cases() {\n",
        "        let mut mask = 0u8;\n",
        "        mask |= rt_bit();\n",
        "        assert_eq!(mask, 0b101);\n",
        "        let mut frames = 0usize;\n",
        "        let items = [rt_bit(), rt_bit()];\n",
        "        for _ in &items { frames += 1; }\n",
        "        assert!(frames > 0);\n",
        "        let mut arr = [rt_bit(), 1];\n",
        "        arr.sort();\n",
        "        assert_eq!(arr[1], 0b101);\n",
        "        assert!(items.iter().any(|p| { matches!(*p, 0b101) }));\n",
        "        verify_mid(rt_bit());\n",
        "    }\n}\n",
    );
    let tmp = make_temp_crate("fake_test_valid", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        max_issues: 50,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: NetworkMode::Offline,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
    };
    let res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 0, "violations: {:?}", res.violations);
    assert!(
        !res.violations
            .iter()
            .any(|v| v.rule_id == "SCOPE-002" || v.message.contains("FAKE-TEST-")),
        "unexpected violations: {:?}",
        res.violations
    );
}

#[test]
fn v64_fake_test_antibypass_blocks_literal_and_cycle_tricks() {
    use archgate::boundary::{
        BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode, ScopeEnforce,
        SnapshotAction, ToolStrictness, run_boundary,
    };
    let src = concat!(
        "fn rt_val() -> i32 { 1 }\n",
        "#[cfg(test)]\nmod tests {\n    use super::rt_val;\n",
        "    fn verify_a() { verify_b(); }\n    fn verify_b() { verify_a(); }\n",
        "    #[test]\n    fn literal_reassign_blocked() {\n",
        "        let mut ok = false;\n        ok = true;\n        assert!(ok);\n    }\n",
        "    #[test]\n    fn const_if_compound_blocked() {\n",
        "        let mut x = 0;\n        if true { x += 1; }\n        assert!(x > 0);\n    }\n",
        "    #[test]\n    fn discarded_matches_blocked() {\n",
        "        { matches!(rt_val(), 1); };\n        let _ = { matches!(rt_val(), 1) };\n",
        "        assert_eq!(rt_val(), 1);\n    }\n",
        "    #[test]\n    fn mutual_empty_cycle_blocked() { verify_a(); }\n",
        "    #[test]\n    fn expect_only_blocked() { let _ = Some(rt_val()).expect(\"ok\"); }\n}\n",
    );
    let tmp = make_temp_crate("fake_test_antibypass", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        max_issues: 50,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: NetworkMode::Offline,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
    };
    let res = run_boundary(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 1);
    let msg_hits = |prefix: &str| {
        res.violations
            .iter()
            .filter(|v| v.rule_id == "SCOPE-002" && v.message.starts_with(prefix))
            .count()
    };
    assert_eq!(msg_hits("FAKE-TEST-001"), 4, "{:?}", res.violations);
    assert_eq!(msg_hits("FAKE-TEST-002"), 2, "{:?}", res.violations);
    assert_eq!(msg_hits("FAKE-TEST-003"), 2, "{:?}", res.violations);
    assert_eq!(msg_hits("FAKE-TEST-005"), 1, "{:?}", res.violations);
}
