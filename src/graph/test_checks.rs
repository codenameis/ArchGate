use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    AttrStyle, Attribute, Block, Expr, ExprCall, File, ImplItem, Item, Lit, Macro, Meta,
    ReturnType, Stmt, Type,
};

use super::normalize::{
    attr_path_string, attrs_have_cfg_test, for_each_effective_meta, is_test_fn_attr,
};
use super::summary::{RuleViolation, StructuralExpectFact, TestAstLockFact};
use super::test_assertions::{HelperEvalMode, inspect_block_assertions};

const HELPER_PREFIXES: [&str; 4] = ["assert_", "check_", "verify_", "expect_"];
const STRUCTURAL_EXPECT_LINTS: [&str; 6] = [
    "clippy::too_many_arguments",
    "clippy::type_complexity",
    "clippy::large_enum_variant",
    "clippy::wrong_self_convention",
    "clippy::excessive_nesting",
    "clippy::too_many_lines",
];

struct HelperCand<'a> {
    name: String,
    block: &'a Block,
    is_unit: bool,
}

#[must_use]
pub fn check_fake_tests(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    let empty_inherited = BTreeMap::new();
    check_module_items(&file.items, &empty_inherited, false, &mut violations);
    violations
}

fn check_module_items(
    items: &[Item],
    inherited: &BTreeMap<String, bool>,
    in_test_mod: bool,
    violations: &mut Vec<RuleViolation>,
) {
    let mut local_helpers = if in_test_mod {
        inherited.clone()
    } else {
        BTreeMap::new()
    };
    collect_direct_helpers(items, &mut local_helpers);
    inspect_direct_tests(items, &local_helpers, violations);

    let next_inherited = if in_test_mod {
        &local_helpers
    } else {
        inherited
    };
    for item in items {
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            let child_in_test = in_test_mod || attrs_have_cfg_test(&m.attrs);
            check_module_items(inner, next_inherited, child_in_test, violations);
        }
    }
}

fn collect_direct_helpers(items: &[Item], helpers: &mut BTreeMap<String, bool>) {
    let mut cands = Vec::new();
    for item in items {
        match item {
            Item::Fn(f) if !f.attrs.iter().any(is_test_fn_attr) => {
                if let Some(cand) = make_helper_cand(&f.sig, &f.block) {
                    cands.push(cand);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && let Some(cand) = make_helper_cand(&f.sig, &f.block)
                    {
                        cands.push(cand);
                    }
                }
            }
            _ => {}
        }
    }
    resolve_helper_candidates(&cands, helpers);
}

fn collect_helpers_in_block(block: &Block, helpers: &mut BTreeMap<String, bool>) {
    let mut cands = Vec::new();
    for stmt in &block.stmts {
        if let Stmt::Item(Item::Fn(f)) = stmt
            && !f.attrs.iter().any(is_test_fn_attr)
            && let Some(cand) = make_helper_cand(&f.sig, &f.block)
        {
            cands.push(cand);
        }
    }
    resolve_helper_candidates(&cands, helpers);
}

fn make_helper_cand<'a>(sig: &syn::Signature, block: &'a Block) -> Option<HelperCand<'a>> {
    let name = sig.ident.to_string();
    if !HELPER_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return None;
    }
    let is_unit = match &sig.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ty) => matches!(&**ty, Type::Tuple(t) if t.elems.is_empty()),
    };
    Some(HelperCand {
        name,
        block,
        is_unit,
    })
}

fn resolve_helper_candidates(cands: &[HelperCand<'_>], helpers: &mut BTreeMap<String, bool>) {
    let mut resolved: BTreeMap<String, bool> = helpers
        .iter()
        .filter_map(|(k, &v)| v.then_some((k.clone(), true)))
        .collect();

    loop {
        let mut changed = false;
        for cand in cands {
            if resolved.get(&cand.name).copied() == Some(true) {
                continue;
            }
            let mut hard_violations = Vec::new();
            let mut bindings = BTreeSet::new();
            let valid_count = inspect_block_assertions(
                cand.block,
                &mut bindings,
                &resolved,
                HelperEvalMode::FixedPointPass,
                &mut hard_violations,
            );
            if valid_count > 0 && hard_violations.is_empty() {
                resolved.insert(cand.name.clone(), true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (name, valid) in resolved {
        if valid {
            helpers.insert(name, true);
        }
    }
    for cand in cands {
        if helpers.get(&cand.name).copied() != Some(true) && cand.is_unit {
            helpers.insert(cand.name.clone(), false);
        }
    }
}

fn inspect_direct_tests(
    items: &[Item],
    local_helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    for item in items {
        match item {
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                inspect_test_fn(
                    &TestFnNode {
                        attrs: &f.attrs,
                        name: &f.sig.ident.to_string(),
                        line: f.sig.ident.span().start().line,
                        block: &f.block,
                    },
                    local_helpers,
                    violations,
                );
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && f.attrs.iter().any(is_test_fn_attr)
                    {
                        inspect_test_fn(
                            &TestFnNode {
                                attrs: &f.attrs,
                                name: &f.sig.ident.to_string(),
                                line: f.sig.ident.span().start().line,
                                block: &f.block,
                            },
                            local_helpers,
                            violations,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

struct TestFnNode<'a> {
    attrs: &'a [Attribute],
    name: &'a str,
    line: usize,
    block: &'a Block,
}

fn inspect_test_fn(
    node: &TestFnNode<'_>,
    global_helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    let TestFnNode {
        attrs,
        name,
        line,
        block,
    } = *node;
    let mut local_helpers = global_helpers.clone();
    collect_helpers_in_block(block, &mut local_helpers);

    let has_valid_should_panic = validate_should_panic(attrs, violations);
    let mut literal_bindings = BTreeSet::new();
    let valid_assertions = inspect_block_assertions(
        block,
        &mut literal_bindings,
        &local_helpers,
        HelperEvalMode::Strict,
        violations,
    );

    if valid_assertions == 0 && !has_valid_should_panic {
        violations.push(RuleViolation {
            rule_id: "FAKE-TEST-001".to_owned(),
            line,
            message: format!("test `{name}` has zero valid runtime assertions"),
            subkind: String::new(),
        });
    } else if !has_valid_should_panic {
        super::test_evasion::check_test_evasion(name, block, &local_helpers, violations);
    }
}

fn validate_should_panic(attrs: &[Attribute], violations: &mut Vec<RuleViolation>) -> bool {
    let mut has_valid = false;
    for_each_effective_meta(attrs, |_, line, meta| {
        if meta
            .path()
            .segments
            .last()
            .is_none_or(|s| s.ident != "should_panic")
        {
            return;
        }
        let mut expected_non_empty = false;
        let parsed_ok = matches!(meta, Meta::List(list) if list
            .parse_nested_meta(|nested| {
                if nested.path.is_ident("expected")
                    && let Ok(Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. })) = nested.value()?.parse::<Expr>()
                    && !s.value().trim().is_empty()
                {
                    expected_non_empty = true;
                }
                Ok(())
            })
            .is_ok());
        if parsed_ok && expected_non_empty {
            has_valid = true;
        } else {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-006".to_owned(),
                line,
                message: "should_panic attribute requires non-empty `expected` string".to_owned(),
                subkind: String::new(),
            });
        }
    });
    has_valid
}

pub(super) fn collect_test_ast_locks(ast: &File) -> Vec<TestAstLockFact> {
    let mut out = Vec::new();
    walk_test_ast_locks(&ast.items, attrs_have_cfg_test(&ast.attrs), &mut out);
    out
}

fn walk_test_ast_locks(items: &[Item], in_test: bool, out: &mut Vec<TestAstLockFact>) {
    struct LockVisitor<'a> {
        out: &'a mut Vec<TestAstLockFact>,
    }
    impl<'ast> Visit<'ast> for LockVisitor<'_> {
        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Expr::Path(ep) = &*node.func
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "read_to_string")
                && let Some(target) = node.args.first().and_then(find_src_rs_lit)
            {
                self.out.push(TestAstLockFact {
                    target,
                    line: node.span().start().line,
                });
            }
            visit::visit_expr_call(self, node);
        }
        fn visit_macro(&mut self, node: &'ast Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "include_str")
                && let Ok(Lit::Str(s)) = syn::parse2::<Lit>(node.tokens.clone())
                && is_repo_src_rs_path(&s.value())
            {
                self.out.push(TestAstLockFact {
                    target: s.value(),
                    line: node.span().start().line,
                });
            }
            visit::visit_macro(self, node);
        }
    }
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    walk_test_ast_locks(inner, in_test || attrs_have_cfg_test(&m.attrs), out);
                }
            }
            Item::Fn(f) if in_test || f.attrs.iter().any(is_test_fn_attr) => {
                LockVisitor { out }.visit_block(&f.block);
            }
            _ => {}
        }
    }
}

fn find_src_rs_lit(expr: &Expr) -> Option<String> {
    let mut found = None;
    super::walk::walk_expr(expr, |node| {
        if found.is_none()
            && let super::walk::AstNode::Expr(Expr::Lit(l)) = node
            && let Lit::Str(s) = &l.lit
            && is_repo_src_rs_path(&s.value())
        {
            found = Some(s.value());
        }
    });
    found
}

fn is_repo_src_rs_path(s: &str) -> bool {
    let norm = s.replace('\\', "/");
    if norm.starts_with('.')
        || norm.contains("/.")
        || norm.contains("snapshots/")
        || norm.contains("fixtures/")
        || norm.contains("target/")
    {
        return false;
    }
    (norm.starts_with("src/") || norm.contains("/src/"))
        && std::path::Path::new(&norm)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
}

pub(super) fn is_exhaustive_match_router_fn(block: &Block) -> bool {
    let Some(Stmt::Expr(Expr::Match(m), _)) = block.stmts.last() else {
        return false;
    };
    m.arms.len() >= 4
        && m.arms.iter().all(|arm| match &arm.pat {
            syn::Pat::Wild(_) => false,
            syn::Pat::Ident(pi) => {
                pi.subpat.is_some()
                    || arm.guard.is_some()
                    || pi
                        .ident
                        .to_string()
                        .chars()
                        .next()
                        .is_some_and(char::is_uppercase)
            }
            _ => true,
        })
}

type ExpectListParser = fn(&Meta) -> Option<(bool, Vec<String>)>;

pub(super) fn collect_structural_expects(
    file: &File,
    parse_expect: ExpectListParser,
) -> Vec<StructuralExpectFact> {
    struct StructExpectVisitor {
        parse_expect: ExpectListParser,
        out: Vec<StructuralExpectFact>,
    }
    impl<'ast> Visit<'ast> for StructExpectVisitor {
        fn visit_item(&mut self, item: &'ast Item) {
            let attrs = super::walk::item_attrs(item).unwrap_or(&[]);
            if attrs_have_cfg_test(attrs)
                || matches!(item, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr))
            {
                return;
            }
            let exempt = matches!(item, Item::Fn(f) if is_exhaustive_match_router_fn(&f.block));
            record_struct_expects(attrs, exempt, self.parse_expect, &mut self.out);
            visit::visit_item(self, item);
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if attrs_have_cfg_test(&item.attrs) || item.attrs.iter().any(is_test_fn_attr) {
                return;
            }
            record_struct_expects(
                &item.attrs,
                is_exhaustive_match_router_fn(&item.block),
                self.parse_expect,
                &mut self.out,
            );
            visit::visit_impl_item_fn(self, item);
        }
    }
    fn record_struct_expects(
        attrs: &[Attribute],
        exempt: bool,
        parse_expect: ExpectListParser,
        out: &mut Vec<StructuralExpectFact>,
    ) {
        for_each_effective_meta(attrs, |style, line, meta| {
            let p = attr_path_string(meta.path());
            if matches!(style, AttrStyle::Outer)
                && (p == "expect" || p.ends_with("::expect"))
                && let Some((_, lints)) = parse_expect(meta)
            {
                for lint in lints {
                    if !(exempt && lint == "clippy::too_many_lines")
                        && STRUCTURAL_EXPECT_LINTS.contains(&lint.as_str())
                    {
                        out.push(StructuralExpectFact { lint, line });
                    }
                }
            }
        });
    }
    let mut visitor = StructExpectVisitor {
        parse_expect,
        out: Vec::new(),
    };
    visitor.visit_file(file);
    visitor.out
}
