use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Block, Expr, File, ImplItem, Item, Meta, TraitItem};
use thiserror::Error;

use super::walk::{AstNode, impl_item_attrs, item_attrs, trait_item_attrs, walk_block, walk_expr};

use super::normalize::{
    attr_path_string, attrs_have_cfg_not_test, for_each_effective_meta, token_stream_mentions_test,
};
pub use super::normalize::{
    attrs_have_cfg_test, attrs_mention_cfg_test_anywhere, has_ignore_attr, is_test_fn_attr,
    normalize_expr, normalize_file,
};
pub use super::shattering::analyze_helper_shattering;
use super::summary::{BANNED_EXPECT_LINTS, RuleViolation};
pub use super::test_checks::check_fake_tests;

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

fn push_rule(
    violations: &mut Vec<RuleViolation>,
    rule_id: &str,
    line: usize,
    message: impl Into<String>,
    subkind: impl Into<String>,
) {
    violations.push(RuleViolation {
        rule_id: rule_id.to_owned(),
        line,
        message: message.into(),
        subkind: subkind.into(),
    });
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
            push_rule(
                violations,
                "TEST-LOCK-001",
                b_item.span().start().line,
                "existing test item or test helper was modified or deleted",
                "",
            );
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
        push_rule(
            violations,
            "TEST-LOCK-001",
            b_mod.ident.span().start().line,
            format!("deleted test module `{}`", b_mod.ident),
            "",
        );
        return;
    };
    if let Some(slot) = matched_after.get_mut(idx) {
        *slot = true;
    }
    if b_mod.attrs != a_mod.attrs || b_mod.vis != a_mod.vis {
        push_rule(
            violations,
            "TEST-LOCK-001",
            a_mod.ident.span().start().line,
            format!("modified test module header `{}`", a_mod.ident),
            "",
        );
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
                push_rule(
                    violations,
                    "TEST-LOCK-002",
                    f.sig.ident.span().start().line,
                    format!("adding #[ignore] on test `{}` is forbidden", f.sig.ident),
                    "",
                );
            }
        }
        Item::Mod(m) if attrs_have_cfg_test(&m.attrs) && m.content.is_some() => {
            if has_ignore_attr(&m.attrs) {
                push_rule(
                    violations,
                    "TEST-LOCK-002",
                    m.ident.span().start().line,
                    "adding #[ignore] on test module is forbidden",
                    "",
                );
            }
            if let Some((_, inner)) = &m.content {
                for child in inner {
                    validate_added_test_item(child, violations);
                }
            }
        }
        other => {
            push_rule(
                violations,
                "TEST-LOCK-003",
                other.span().start().line,
                "only new test functions may be added under test lock",
                "",
            );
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
    allow_router_too_many_lines: bool,
}

impl IroncladVisitor<'_> {
    fn visit_fn_like(&mut self, attrs: &[Attribute], sig: &syn::Signature, block: &syn::Block) {
        let prev = self.allow_router_too_many_lines;
        let router = super::test_checks::is_exhaustive_match_router_fn(block);
        for attr in attrs {
            inspect_ironclad_attrs(
                std::slice::from_ref(attr),
                ExpectScope::ItemOrExpr,
                router,
                self.violations,
            );
        }
        self.allow_router_too_many_lines = false;
        visit::visit_signature(self, sig);
        visit::visit_block(self, block);
        self.allow_router_too_many_lines = prev;
    }
}

impl<'ast> Visit<'ast> for IroncladVisitor<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Mod(m) => {
                inspect_ironclad_attrs(&m.attrs, ExpectScope::Module, false, self.violations);
                if let Some((_, inner)) = &m.content {
                    for c in inner {
                        self.visit_item(c);
                    }
                }
            }
            Item::Fn(f) => self.visit_fn_like(&f.attrs, &f.sig, &f.block),
            _ => visit::visit_item(self, item),
        }
    }
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.visit_fn_like(&item.attrs, &item.sig, &item.block);
    }
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        inspect_ironclad_attrs(
            std::slice::from_ref(attr),
            ExpectScope::ItemOrExpr,
            self.allow_router_too_many_lines,
            self.violations,
        );
    }
}

#[must_use]
pub fn check_ironclad(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    IroncladVisitor {
        violations: &mut violations,
        allow_router_too_many_lines: false,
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
    allow_router_too_many_lines: bool,
    violations: &mut Vec<RuleViolation>,
) {
    for_each_effective_meta(attrs, |style, line, meta| {
        let path_str = attr_path_string(meta.path());
        if path_str == "allow" || path_str.ends_with("::allow") {
            let lints = extract_allow_lints(meta);
            if lints.is_empty() {
                push_rule(
                    violations,
                    "IRONCLAD-001",
                    line,
                    "#[allow] / #![allow] attributes are forbidden",
                    "allow:unknown",
                );
            } else {
                for lint in lints {
                    push_rule(
                        violations,
                        "IRONCLAD-001",
                        line,
                        format!("allow({lint}) lint attribute is forbidden"),
                        format!("allow:{lint}"),
                    );
                }
            }
        } else if path_str == "mutants::skip" || path_str.ends_with("::mutants::skip") {
            push_rule(
                violations,
                "IRONCLAD-002",
                line,
                "#[mutants::skip] is forbidden",
                "mutants_skip",
            );
        } else if path_str == "expect" || path_str.ends_with("::expect") {
            validate_expect_meta(
                &ExpectMetaInput {
                    style,
                    line,
                    meta,
                    scope,
                    allow_router_too_many_lines,
                },
                violations,
            );
        }
    });
}

fn extract_allow_lints(meta: &Meta) -> Vec<String> {
    parse_lint_list(meta, false).map_or_else(Vec::new, |(_, lints)| lints)
}

pub(crate) fn parse_expect_list(meta: &Meta) -> Option<(bool, Vec<String>)> {
    parse_lint_list(meta, true)
}

fn parse_lint_list(meta: &Meta, check_reason: bool) -> Option<(bool, Vec<String>)> {
    let Meta::List(list) = meta else { return None };
    let mut has_reason = false;
    let mut lint_paths = Vec::new();
    let ok = list.parse_nested_meta(|nested| {
        if nested.path.is_ident("reason") {
            if check_reason {
                if let Ok(Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                })) = nested.value()?.parse::<Expr>()
                    && !s.value().trim().is_empty()
                {
                    has_reason = true;
                }
            } else if let Ok(val) = nested.value() {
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
    });
    ok.is_ok().then_some((has_reason, lint_paths))
}

struct ExpectMetaInput<'a> {
    style: AttrStyle,
    line: usize,
    meta: &'a Meta,
    scope: ExpectScope,
    allow_router_too_many_lines: bool,
}

fn validate_expect_meta(input: &ExpectMetaInput<'_>, violations: &mut Vec<RuleViolation>) {
    let ExpectMetaInput {
        style,
        line,
        meta,
        scope,
        allow_router_too_many_lines,
    } = *input;
    if matches!(style, AttrStyle::Inner(_)) {
        push_rule(
            violations,
            "IRONCLAD-003",
            line,
            "crate/module-wide inner `expect` attribute is forbidden",
            "expect:inner",
        );
        return;
    }
    let Some((has_reason, lint_paths)) = parse_expect_list(meta) else {
        push_rule(
            violations,
            "IRONCLAD-003",
            line,
            "#[expect] must list lint name and non-empty reason",
            "expect:missing_reason",
        );
        return;
    };

    if !has_reason || lint_paths.is_empty() {
        push_rule(
            violations,
            "IRONCLAD-003",
            line,
            "outer `expect` attribute requires a non-empty `reason`",
            "expect:missing_reason",
        );
        return;
    }

    for lint in lint_paths {
        if allow_router_too_many_lines && lint == "clippy::too_many_lines" {
            continue;
        }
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
            push_rule(violations, "IRONCLAD-003", line, message, subkind);
        }
    }
}

#[must_use]
pub fn check_prod_test_cheating(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    for item in &file.items {
        check_prod_item(item, &mut violations);
    }
    violations
}

fn check_prod_attrs(attrs: &[Attribute], line: usize, violations: &mut Vec<RuleViolation>) {
    if attrs_have_cfg_not_test(attrs) {
        violations.push(RuleViolation {
            rule_id: "SCOPE-002".to_owned(),
            line,
            message: "#[cfg(not(test))] in production code is forbidden".to_owned(),
            subkind: "cfg_not_test".to_owned(),
        });
    }
}

fn check_prod_item(item: &Item, violations: &mut Vec<RuleViolation>) {
    let attrs = item_attrs(item).unwrap_or(&[]);
    check_prod_attrs(attrs, item.span().start().line, violations);
    match item {
        Item::Mod(m) => {
            if attrs_have_cfg_test(&m.attrs) {
                return;
            }
            if let Some((_, items)) = &m.content {
                for child in items {
                    check_prod_item(child, violations);
                }
            }
        }
        Item::Fn(f) if !f.attrs.iter().any(is_test_fn_attr) && !attrs_have_cfg_test(&f.attrs) => {
            check_prod_block(&f.block, violations);
        }
        Item::Const(c) if !attrs_have_cfg_test(&c.attrs) => check_prod_expr(&c.expr, violations),
        Item::Static(s) if !attrs_have_cfg_test(&s.attrs) => check_prod_expr(&s.expr, violations),
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            check_prod_impl_items(&imp.items, violations);
        }
        Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
            check_prod_trait_items(&tr.items, violations);
        }
        _ => {}
    }
}

fn check_prod_impl_items(items: &[ImplItem], violations: &mut Vec<RuleViolation>) {
    for ii in items {
        let line = ii.span().start().line;
        let attrs = impl_item_attrs(ii).unwrap_or(&[]);
        check_prod_attrs(attrs, line, violations);
        let is_test_attr = matches!(ii, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if is_test_attr || attrs_have_cfg_test(attrs) {
            violations.push(RuleViolation {
                rule_id: "SCOPE-002".to_owned(),
                line,
                message: "#[cfg(test)] on impl item in production code is forbidden".to_owned(),
                subkind: "cfg_test_in_prod".to_owned(),
            });
            continue;
        }
        match ii {
            ImplItem::Fn(f) => check_prod_block(&f.block, violations),
            ImplItem::Const(c) => check_prod_expr(&c.expr, violations),
            _ => {}
        }
    }
}

fn check_prod_trait_items(items: &[TraitItem], violations: &mut Vec<RuleViolation>) {
    for ti in items {
        let line = ti.span().start().line;
        let attrs = trait_item_attrs(ti).unwrap_or(&[]);
        check_prod_attrs(attrs, line, violations);
        let is_test_attr = matches!(ti, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if is_test_attr || attrs_have_cfg_test(attrs) {
            violations.push(RuleViolation {
                rule_id: "SCOPE-002".to_owned(),
                line,
                message: "#[cfg(test)] on trait item in production code is forbidden".to_owned(),
                subkind: "cfg_test_in_prod".to_owned(),
            });
            continue;
        }
        match ti {
            TraitItem::Fn(f) => {
                if let Some(block) = &f.default {
                    check_prod_block(block, violations);
                }
            }
            TraitItem::Const(c) => {
                if let Some((_, expr)) = &c.default {
                    check_prod_expr(expr, violations);
                }
            }
            _ => {}
        }
    }
}

fn check_prod_block(block: &Block, violations: &mut Vec<RuleViolation>) {
    walk_block(block, |node| check_prod_node(node, violations));
}

fn check_prod_expr(expr: &Expr, violations: &mut Vec<RuleViolation>) {
    walk_expr(expr, |node| check_prod_node(node, violations));
}

fn check_prod_node(node: &AstNode<'_>, violations: &mut Vec<RuleViolation>) {
    match node {
        AstNode::Attrs(attrs) => {
            if attrs_mention_cfg_test_anywhere(attrs) {
                let line = attrs.first().map_or(1, |a| a.span().start().line);
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line,
                    message: "#[cfg(...test...)] inside production function body is forbidden"
                        .to_owned(),
                    subkind: "cfg_test_in_prod".to_owned(),
                });
            }
        }
        AstNode::Macro(mac) => {
            if mac.path.segments.last().is_some_and(|s| s.ident == "cfg")
                && token_stream_mentions_test(&mac.tokens)
            {
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line: mac.span().start().line,
                    message: "cfg!(...test...) in production code is forbidden".to_owned(),
                    subkind: "cfg_macro_test".to_owned(),
                });
            }
        }
        AstNode::Expr(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{RuleError, attrs_have_cfg_test, check_append_only_tests};

    #[test]
    fn cfg_test_predicate_and_fail_closed_parse_work() {
        let item_pos: syn::ItemFn = syn::parse_str("#[cfg(all(test, unix))] fn f() {}").unwrap();
        assert!(attrs_have_cfg_test(&item_pos.attrs));
        let item_any: syn::ItemFn = syn::parse_str("#[cfg(any(test, unix))] fn h() {}").unwrap();
        assert!(!attrs_have_cfg_test(&item_any.attrs));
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
