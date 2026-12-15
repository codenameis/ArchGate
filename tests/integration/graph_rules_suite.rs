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
