use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Expr, File, Item, Meta};
use thiserror::Error;

use super::walk::item_attrs;

use super::normalize::{attr_path_string, for_each_effective_meta};
pub use super::normalize::{
    attrs_have_cfg_test, attrs_mention_cfg_test_anywhere, has_ignore_attr, is_test_fn_attr,
    normalize_expr, normalize_file,
};
pub use super::prod_cheating::check_prod_test_cheating;
pub use super::shattering::analyze_helper_shattering;
pub use super::summary::RuleViolation;
pub use super::test_checks::check_fake_tests;

const BANNED_EXPECT_LINTS: [&str; 38] = [
    "warnings",
    "clippy::all",
    "clippy::perf",
    "clippy::complexity",
    "clippy::restriction",
    "clippy::suspicious",
    "clippy::correctness",
    "clippy::nursery",
    "clippy::cargo",
    "clippy::too_many_lines",
    "clippy::cognitive_complexity",
    "unsafe_code",
    "unsafe_op_in_unsafe_fn",
    "unused_must_use",
    "unfulfilled_lint_expectations",
    "unreachable_pub",
    "let_underscore_drop",
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::dbg_macro",
    "clippy::indexing_slicing",
    "clippy::let_underscore_must_use",
    "clippy::underscore_drop",
    "clippy::map_err_ignore",
    "clippy::allow_attributes",
    "clippy::allow_attributes_without_reason",
    "clippy::items_after_test_module",
    "clippy::print_stdout",
    "clippy::print_stderr",
    "clippy::disallowed_methods",
    "clippy::disallowed_types",
    "clippy::unreachable",
    "clippy::unwrap_in_result",
    "clippy::panic_in_result_fn",
    "clippy::get_unwrap",
];

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("failed to parse {side} Rust source: {message}")]
    ParseFailed { side: &'static str, message: String },
}

pub fn check_append_only_tests(
    before_src: &str,
    after_src: &str,
    is_dedicated_test_file: bool,
) -> Result<Vec<RuleViolation>, RuleError> {
    let mut before_ast = syn::parse_file(before_src).map_err(|err| RuleError::ParseFailed {
        side: "before",
        message: err.to_string(),
    })?;
    let mut after_ast = syn::parse_file(after_src).map_err(|err| RuleError::ParseFailed {
        side: "after",
        message: err.to_string(),
    })?;
    normalize_file(&mut before_ast);
    normalize_file(&mut after_ast);

    let mut violations = Vec::new();
    let before_items: Vec<&Item> = before_ast
        .items
        .iter()
        .filter(|it| is_dedicated_test_file || is_test_scope_item(it))
        .collect();
    let after_items: Vec<&Item> = after_ast
        .items
        .iter()
        .filter(|it| is_dedicated_test_file || is_test_scope_item(it))
        .collect();
    compare_test_scope(&before_items, &after_items, &mut violations);
    Ok(violations)
}

fn is_test_scope_item(item: &Item) -> bool {
    let attrs = item_attrs(item).unwrap_or(&[]);
    if attrs_have_cfg_test(attrs) {
        return true;
    }
    matches!(item, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr))
}

fn compare_test_scope(before: &[&Item], after: &[&Item], violations: &mut Vec<RuleViolation>) {
    let mut matched_after = vec![false; after.len()];

    for &b_item in before {
        if let Item::Mod(b_mod) = b_item
            && let Some((_, b_inner)) = &b_mod.content
        {
            match_inline_test_mod(b_mod, b_inner, after, &mut matched_after, violations);
            continue;
        }

        let found = after.iter().copied().enumerate().find(|(idx, a_item)| {
            !matched_after.get(*idx).copied().unwrap_or(true) && *a_item == b_item
        });
        if let Some((idx, _)) = found {
            if let Some(slot) = matched_after.get_mut(idx) {
                *slot = true;
            }
        } else {
            violations.push(RuleViolation {
                rule_id: "TEST-LOCK-001".to_owned(),
                line: b_item.span().start().line,
                message: "existing test item or test helper was modified or deleted".to_owned(),
                subkind: String::new(),
            });
        }
    }

    for (idx, &a_item) in after.iter().enumerate() {
        if !matched_after.get(idx).copied().unwrap_or(false) {
            validate_added_test_item(a_item, violations);
        }
    }
}

fn match_inline_test_mod(
    b_mod: &syn::ItemMod,
    b_inner: &[Item],
    after: &[&Item],
    matched_after: &mut [bool],
    violations: &mut Vec<RuleViolation>,
) {
    let found = after.iter().enumerate().find(|(idx, a_item)| {
        !matched_after.get(*idx).copied().unwrap_or(true)
            && matches!(a_item, Item::Mod(a_mod) if a_mod.ident == b_mod.ident && a_mod.content.is_some())
    });
    let Some((idx, Item::Mod(a_mod))) = found else {
        violations.push(RuleViolation {
            rule_id: "TEST-LOCK-001".to_owned(),
            line: b_mod.ident.span().start().line,
            message: format!("deleted test module `{}`", b_mod.ident),
            subkind: String::new(),
        });
        return;
    };
    if let Some(slot) = matched_after.get_mut(idx) {
        *slot = true;
    }
    if b_mod.attrs != a_mod.attrs || b_mod.vis != a_mod.vis {
        violations.push(RuleViolation {
            rule_id: "TEST-LOCK-001".to_owned(),
            line: a_mod.ident.span().start().line,
            message: format!("modified test module header `{}`", a_mod.ident),
            subkind: String::new(),
        });
    }
    if let Some((_, a_inner)) = &a_mod.content {
        let b_refs: Vec<&Item> = b_inner.iter().collect();
        let a_refs: Vec<&Item> = a_inner.iter().collect();
        compare_test_scope(&b_refs, &a_refs, violations);
    }
}

fn validate_added_test_item(item: &Item, violations: &mut Vec<RuleViolation>) {
    match item {
        Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
            if has_ignore_attr(&f.attrs) {
                violations.push(RuleViolation {
                    rule_id: "TEST-LOCK-002".to_owned(),
                    line: f.sig.ident.span().start().line,
                    message: format!("adding #[ignore] on test `{}` is forbidden", f.sig.ident),
                    subkind: String::new(),
                });
            }
        }
        Item::Mod(m) if attrs_have_cfg_test(&m.attrs) && m.content.is_some() => {
            if has_ignore_attr(&m.attrs) {
                violations.push(RuleViolation {
                    rule_id: "TEST-LOCK-002".to_owned(),
                    line: m.ident.span().start().line,
                    message: "adding #[ignore] on test module is forbidden".to_owned(),
                    subkind: String::new(),
                });
            }
            if let Some((_, inner)) = &m.content {
                for child in inner {
                    validate_added_test_item(child, violations);
                }
            }
        }
        other => {
            violations.push(RuleViolation {
                rule_id: "TEST-LOCK-003".to_owned(),
                line: other.span().start().line,
                message: "only new test functions may be added under test lock".to_owned(),
                subkind: String::new(),
            });
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectScope {
    ItemOrExpr,
    Module,
}

struct IroncladVisitor<'a> {
    violations: &'a mut Vec<RuleViolation>,
}

impl<'ast> Visit<'ast> for IroncladVisitor<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if let Item::Mod(m) = item {
            inspect_ironclad_attrs(&m.attrs, ExpectScope::Module, self.violations);
            if let Some((_, inner)) = &m.content {
                for child in inner {
                    self.visit_item(child);
                }
            }
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        inspect_ironclad_attrs(
            std::slice::from_ref(attr),
            ExpectScope::ItemOrExpr,
            self.violations,
        );
    }
}

#[must_use]
pub fn check_ironclad(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    IroncladVisitor {
        violations: &mut violations,
    }
    .visit_file(file);
    violations
}

pub(super) fn valid_outer_expect_unsafe_lines(attrs: &[Attribute]) -> Vec<usize> {
    let mut lines = Vec::new();
    for_each_effective_meta(attrs, |style, line, meta| {
        if !matches!(style, AttrStyle::Outer) {
            return;
        }
        let path_str = attr_path_string(meta.path());
        if (path_str == "expect" || path_str.ends_with("::expect"))
            && let Some((true, lint_paths)) = parse_expect_list(meta)
            && lint_paths.iter().any(|lint| lint == "unsafe_code")
        {
            lines.push(line);
        }
    });
    lines
}

fn inspect_ironclad_attrs(
    attrs: &[Attribute],
    scope: ExpectScope,
    violations: &mut Vec<RuleViolation>,
) {
    for_each_effective_meta(attrs, |style, line, meta| {
        let path_str = attr_path_string(meta.path());
        if path_str == "allow" || path_str.ends_with("::allow") {
            let lints = extract_allow_lints(meta);
            if lints.is_empty() {
                violations.push(RuleViolation {
                    rule_id: "IRONCLAD-001".to_owned(),
                    line,
                    message: "#[allow] / #![allow] attributes are forbidden".to_owned(),
                    subkind: "allow:unknown".to_owned(),
                });
            } else {
                for lint in lints {
                    violations.push(RuleViolation {
                        rule_id: "IRONCLAD-001".to_owned(),
                        line,
                        message: format!("allow({lint}) lint attribute is forbidden"),
                        subkind: format!("allow:{lint}"),
                    });
                }
            }
        } else if path_str == "mutants::skip" || path_str.ends_with("::mutants::skip") {
            violations.push(RuleViolation {
                rule_id: "IRONCLAD-002".to_owned(),
                line,
                message: "#[mutants::skip] is forbidden".to_owned(),
                subkind: "mutants_skip".to_owned(),
            });
        } else if path_str == "expect" || path_str.ends_with("::expect") {
            validate_expect_meta(style, line, meta, scope, violations);
        }
    });
}

fn extract_allow_lints(meta: &Meta) -> Vec<String> {
    let Meta::List(list) = meta else {
        return Vec::new();
    };
    let mut lint_paths = Vec::new();
    let ok = list
        .parse_nested_meta(|nested| {
            if nested.path.is_ident("reason") {
                if let Ok(val) = nested.value() {
                    drop(val.parse::<Expr>()?);
                }
                return Ok(());
            }
            lint_paths.push(attr_path_string(&nested.path));
            if nested.input.peek(syn::token::Paren) {
                let inner;
                let _ = syn::parenthesized!(inner in nested.input);
                drop(inner.parse::<TokenStream>()?);
            }
            Ok(())
        })
        .is_ok();
    if ok { lint_paths } else { Vec::new() }
}

fn parse_expect_list(meta: &Meta) -> Option<(bool, Vec<String>)> {
    let Meta::List(list) = meta else {
        return None;
    };
    let mut has_reason = false;
    let mut lint_paths = Vec::new();
    let parse_ok = list.parse_nested_meta(|nested| {
        if nested.path.is_ident("reason") {
            if let Ok(Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            })) = nested.value()?.parse::<Expr>()
                && !s.value().trim().is_empty()
            {
                has_reason = true;
            }
            return Ok(());
        }
        lint_paths.push(attr_path_string(&nested.path));
        if nested.input.peek(syn::token::Paren) {
            let inner;
            let _ = syn::parenthesized!(inner in nested.input);
            drop(inner.parse::<TokenStream>()?);
        }
        Ok(())
    });
    parse_ok.is_ok().then_some((has_reason, lint_paths))
}

fn validate_expect_meta(
    style: AttrStyle,
    line: usize,
    meta: &Meta,
    scope: ExpectScope,
    violations: &mut Vec<RuleViolation>,
) {
    if matches!(style, AttrStyle::Inner(_)) {
        violations.push(RuleViolation {
            rule_id: "IRONCLAD-003".to_owned(),
            line,
            message: "crate/module-wide inner `expect` attribute is forbidden".to_owned(),
            subkind: "expect:inner".to_owned(),
        });
        return;
    }
    let Some((has_reason, lint_paths)) = parse_expect_list(meta) else {
        violations.push(RuleViolation {
            rule_id: "IRONCLAD-003".to_owned(),
            line,
            message: "#[expect] must list lint name and non-empty reason".to_owned(),
            subkind: "expect:missing_reason".to_owned(),
        });
        return;
    };

    if !has_reason || lint_paths.is_empty() {
        violations.push(RuleViolation {
            rule_id: "IRONCLAD-003".to_owned(),
            line,
            message: "outer `expect` attribute requires a non-empty `reason`".to_owned(),
            subkind: "expect:missing_reason".to_owned(),
        });
        return;
    }

    for lint in lint_paths {
        if BANNED_EXPECT_LINTS.contains(&lint.as_str()) {
            let (message, subkind) = if lint == "unsafe_code" && scope == ExpectScope::Module {
                (
                    "module-wide `expect(unsafe_code)` is forbidden".to_owned(),
                    "expect:unsafe_code_module".to_owned(),
                )
            } else {
                (
                    format!("`expect({lint})` targets a forbidden Tier-1 or broad lint"),
                    format!("expect:{lint}"),
                )
            };
            violations.push(RuleViolation {
                rule_id: "IRONCLAD-003".to_owned(),
                line,
                message,
                subkind,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RuleError, attrs_have_cfg_test, check_append_only_tests};

    #[test]
    fn cfg_test_predicate_and_fail_closed_parse_work() {
        let item_pos: syn::ItemFn = syn::parse_str("#[cfg(any(test, unix))] fn f() {}").unwrap();
        assert!(attrs_have_cfg_test(&item_pos.attrs));
        let item_neg: syn::ItemFn = syn::parse_str("#[cfg(not(test))] fn g() {}").unwrap();
        assert!(!attrs_have_cfg_test(&item_neg.attrs));

        let err = check_append_only_tests("fn ok() {}", "fn broken( {", false).unwrap_err();
        assert!(matches!(err, RuleError::ParseFailed { side: "after", .. }));
    }

    #[test]
    fn w2_cfg_attr_unwrapping_blocks_bypasses_and_allows_valid_expect() {
        use super::{check_ironclad, has_ignore_attr};
        use crate::graph::RuleViolation;

        let blocked = [
            concat!("#", "[cfg_attr(all(), ", "allow", "(dead_code))] fn f() {}"),
            concat!("#", "[cfg_attr(true, ", "allow", "(warnings))] fn f() {}"),
            concat!("#", "[cfg_attr(all(), mutants::skip)] fn f() {}"),
            concat!(
                "#",
                "[cfg_attr(windows, ",
                "expect",
                "(clippy::",
                "unwrap_used",
                ", reason = \"x\"))] fn f() {}"
            ),
            concat!(
                "#",
                "![cfg_attr(windows, ",
                "expect",
                "(clippy::cast_precision_loss, reason = \"x\"))] fn f() {}"
            ),
        ];
        let empty: Vec<RuleViolation> = Vec::new();
        for src in blocked {
            let ast = syn::parse_file(src).unwrap();
            assert_ne!(check_ironclad(&ast), empty, "expected block for: {src}");
        }

        let ignored: syn::ItemFn =
            syn::parse_str("#[cfg_attr(all(), ignore)] fn ignored_t() {}").unwrap();
        assert!(has_ignore_attr(&ignored.attrs));

        let valid_src = concat!(
            "#",
            "[cfg_attr(windows, ",
            "expect",
            "(clippy::cast_precision_loss, reason = \"bounded\"))] ",
            "fn ok(n: u64) -> f64 { n as f64 }"
        );
        let valid_ast = syn::parse_file(valid_src).unwrap();
        assert_eq!(check_ironclad(&valid_ast), empty);
    }

    #[test]
    fn w2_fake_tests_visit_await_break_const_raw_addr() {
        use super::check_fake_tests;
        use crate::graph::RuleViolation;

        let empty: Vec<RuleViolation> = Vec::new();
        let valid_src = r"
async fn verify_ok(v: i32) { assert!(v > 0); }
fn verify_ref(v: &i32) -> *const i32 { assert!(*v > 0); v }
#[tokio::test]
async fn await_helper_ok() {
    verify_ok(compute().await).await;
}
#[test]
fn raw_addr_helper_ok() {
    let x = compute();
    let _p = unsafe { &raw const *verify_ref(&x) };
}
";
        let valid_ast = syn::parse_file(valid_src).unwrap();
        assert_eq!(check_fake_tests(&valid_ast), empty);

        for bad_src in [
            concat!(
                "#[tokio::test] async fn fake_await() { async { ",
                "assert!",
                "(true); }.await; }"
            ),
            concat!(
                "#[test] fn fake_break() { loop { break { ",
                "assert!",
                "(true); }; } }"
            ),
            concat!(
                "#[test] fn fake_const() { const { ",
                "assert!",
                "(true); }; }"
            ),
        ] {
            let bad_ast = syn::parse_file(bad_src).unwrap();
            let violations = check_fake_tests(&bad_ast);
            assert!(
                violations.iter().any(|v| v.rule_id == "FAKE-TEST-002"),
                "expected FAKE-TEST-002 for: {bad_src}, got: {violations:?}"
            );
        }
    }

    #[test]
    fn w2_prod_cheating_checks_impl_and_trait_items_and_shattering_scoping() {
        use super::{analyze_helper_shattering, check_prod_test_cheating};

        let cheat_src = r"
struct Foo;
impl Foo {
    #[cfg(not(test))]
    fn prod_only() {}
    #[cfg(test)]
    fn sneaky_test() {}
    #[cfg_attr(all(), mutants::skip)]
    const SECRET: i32 = 1;
}
trait Bar {
    #[cfg(not(test))]
    fn t_prod() {}
    #[cfg(test)]
    fn t_test() {}
    #[cfg_attr(all(), mutants::skip)]
    const TV: i32 = 2;
}
";
        let cheat_ast = syn::parse_file(cheat_src).unwrap();
        let violations = check_prod_test_cheating(&cheat_ast);
        assert_eq!(violations.len(), 4, "got: {violations:?}");
        assert!(violations.iter().all(|v| v.subkind != "mutants_skip"));
        let skips = super::check_ironclad(&cheat_ast)
            .into_iter()
            .filter(|v| v.rule_id == "IRONCLAD-002" && v.subkind == "mutants_skip")
            .count();
        assert_eq!(skips, 2);

        let scoped_src = r"
struct Foo;
impl Foo {
    fn step1(&self, x: i32) -> i32 { x + 1 }
    fn step2(&self, x: i32) -> i32 { x * 2 }
    fn parse(&self, x: i32) -> i32 { x - 3 }
    pub fn entry(&self, v: i32) -> i32 {
        let a = self.step1(v);
        let b = self.step2(a);
        self.parse(b)
    }
}
struct Bar;
impl Bar {
    fn step1(&self, x: i32) -> i32 { x + 10 }
    fn step2(&self, x: i32) -> i32 { x * 20 }
    fn step3(&self, x: i32) -> i32 { x - 30 }
    pub fn entry(&self, s: &str, v: i32) -> i32 {
        let _ext: i32 = s.parse().unwrap_or(0);
        let a = self.step1(v);
        let b = self.step2(a);
        self.step3(b)
    }
}
";
        let scoped_ast = syn::parse_file(scoped_src).unwrap();
        let metrics = analyze_helper_shattering(&scoped_ast);
        let names: Vec<&str> = metrics.iter().map(|m| m.fn_name.as_str()).collect();
        for expected in [
            "Foo::step1",
            "Foo::step2",
            "Foo::parse",
            "Bar::step1",
            "Bar::step2",
            "Bar::step3",
        ] {
            assert!(
                names.contains(&expected),
                "missing scoped helper {expected} in {metrics:?}"
            );
        }
    }
}
