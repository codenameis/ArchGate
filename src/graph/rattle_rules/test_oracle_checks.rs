use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Item, Macro};

use crate::policy::{RattleDiagnostic, RattleExitCode};

use super::super::rules::is_test_fn_attr;
use super::{DiagMeta, push_diag};

const GENERIC_NON_ORACLE_FNS: [&str; 22] = [
    "new",
    "default",
    "len",
    "is_empty",
    "clone",
    "cloned",
    "copied",
    "from",
    "into",
    "fmt",
    "eq",
    "cmp",
    "push",
    "insert",
    "get",
    "iter",
    "collect",
    "to_string",
    "to_owned",
    "as_str",
    "ok",
    "err",
];

pub(super) struct TestAssertProfile {
    line: usize,
    pub(super) count: usize,
    eq_count: usize,
    pub(super) only_tautology: bool,
    pub(super) only_weak_ok_some: bool,
    should_panic_expected: Option<String>,
    normalized_asserts: BTreeMap<String, usize>,
}

#[must_use]
pub fn check_baseline_test_monotonicity(
    rel_path: &str,
    before_src: &str,
    after_src: &str,
) -> Vec<RattleDiagnostic> {
    let Ok(before_ast) = syn::parse_file(before_src) else {
        return Vec::new();
    };
    let Ok(after_ast) = syn::parse_file(after_src) else {
        return vec![RattleDiagnostic {
            rule_id: "RG-TRUST-003".to_owned(),
            exit_code: RattleExitCode::TrustViolation.code(),
            file: rel_path.to_owned(),
            line: 1,
            col: 1,
            message: "failed to parse modified test file for monotonicity verification".to_owned(),
            fix: "fix syntax error in baseline test file".to_owned(),
        }];
    };
    let mut before_map = BTreeMap::new();
    let mut after_map = BTreeMap::new();
    collect_test_assert_profiles(&before_ast.items, "", &mut before_map);
    collect_test_assert_profiles(&after_ast.items, "", &mut after_map);

    let mut out = Vec::new();
    for (name, b_prof) in before_map {
        let Some(a_prof) = after_map.get(&name) else {
            continue;
        };
        compare_single_test_profile(rel_path, &name, &b_prof, a_prof, &mut out);
    }
    out
}

fn compare_single_test_profile(
    rel_path: &str,
    name: &str,
    b_prof: &TestAssertProfile,
    a_prof: &TestAssertProfile,
    out: &mut Vec<RattleDiagnostic>,
) {
    let meta = DiagMeta {
        rule_id: "RG-TRUST-003",
        exit_code: RattleExitCode::TrustViolation.code(),
        file: rel_path,
        line: a_prof.line,
        col: 1,
    };
    if a_prof.count < b_prof.count {
        push_diag(
            out,
            meta,
            format!(
                "assertion count reduced in baseline test '{name}' ({} -> {})",
                b_prof.count, a_prof.count
            ),
            "preserve all baseline assertions verbatim",
        );
    } else if a_prof.eq_count < b_prof.eq_count {
        push_diag(
            out,
            meta,
            format!(
                "equality assertion weakened in baseline test '{name}' (assert_eq {} -> {})",
                b_prof.eq_count, a_prof.eq_count
            ),
            "restore original assert_eq! predicate",
        );
    } else if b_prof
        .normalized_asserts
        .iter()
        .any(|(sig, cnt)| a_prof.normalized_asserts.get(sig).copied().unwrap_or(0) < *cnt)
    {
        push_diag(
            out,
            meta,
            format!("baseline assertion altered or relaxed in '{name}'"),
            "preserve original baseline assertions verbatim (append-only)",
        );
    }
    if let Some(ref b_exp) = b_prof.should_panic_expected {
        let weakened = match &a_prof.should_panic_expected {
            None => true,
            Some(a_exp) => a_exp.len() < b_exp.len() || !a_exp.contains(b_exp.as_str()),
        };
        if weakened {
            push_diag(
                out,
                meta,
                format!("should_panic(expected = \"{b_exp}\") weakened in '{name}'"),
                "preserve baseline expected panic substring",
            );
        }
    }
}

fn collect_test_assert_profiles(
    items: &[Item],
    mod_prefix: &str,
    out: &mut BTreeMap<String, TestAssertProfile>,
) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let next_prefix = if mod_prefix.is_empty() {
                        m.ident.to_string()
                    } else {
                        format!("{mod_prefix}::{}", m.ident)
                    };
                    collect_test_assert_profiles(inner, &next_prefix, out);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let mut prof = measure_block_asserts(&f.block);
                prof.line = f.sig.span().start().line;
                prof.should_panic_expected = f
                    .attrs
                    .iter()
                    .find(|a| a.path().is_ident("should_panic"))
                    .and_then(extract_should_panic_expected);
                let key = if mod_prefix.is_empty() {
                    f.sig.ident.to_string()
                } else {
                    format!("{mod_prefix}::{}", f.sig.ident)
                };
                out.insert(key, prof);
            }
            _ => {}
        }
    }
}

pub(super) fn measure_block_asserts(block: &Block) -> TestAssertProfile {
    let mut prof = TestAssertProfile {
        line: 1,
        count: 0,
        eq_count: 0,
        only_tautology: false,
        only_weak_ok_some: false,
        should_panic_expected: None,
        normalized_asserts: BTreeMap::new(),
    };
    let mut taut_count = 0usize;
    let mut weak_count = 0usize;
    let mut v = AssertMeasureVisitor {
        prof: &mut prof,
        taut_count: &mut taut_count,
        weak_count: &mut weak_count,
    };
    v.visit_block(block);
    prof.only_tautology = prof.count > 0 && taut_count == prof.count;
    prof.only_weak_ok_some = prof.count > 0 && weak_count == prof.count;
    prof
}

struct AssertMeasureVisitor<'a> {
    prof: &'a mut TestAssertProfile,
    taut_count: &'a mut usize,
    weak_count: &'a mut usize,
}

impl<'ast> Visit<'ast> for AssertMeasureVisitor<'_> {
    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = node
            .path
            .segments
            .last()
            .map_or_default(|s| s.ident.to_string());
        if matches!(
            name.as_str(),
            "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
        ) {
            let txt = node.tokens.to_string().replace(' ', "");
            self.prof.count += 1;
            *self
                .prof
                .normalized_asserts
                .entry(format!("{name}:{txt}"))
                .or_insert(0) += 1;
            if name.contains("eq") {
                self.prof.eq_count += 1;
                if let Some((lhs, rhs)) = txt.split_once(',')
                    && lhs == rhs.split(',').next().unwrap_or(rhs)
                {
                    *self.taut_count += 1;
                }
            } else if txt == "true" || txt == "!false" {
                *self.taut_count += 1;
            }
            if is_weak_ok_some_assert(&name, &txt) {
                *self.weak_count += 1;
            }
        }
        visit::visit_macro(self, node);
    }
}

fn is_weak_ok_some_assert(macro_name: &str, compact: &str) -> bool {
    let inner = compact.strip_prefix('!').unwrap_or(compact);
    if matches!(macro_name, "assert_eq" | "debug_assert_eq") {
        let eq_bool = (compact.contains(".is_ok(),true")
            || compact.contains("true,") && compact.contains(".is_ok()")
            || compact.contains(".is_some(),true")
            || compact.contains("true,") && compact.contains(".is_some()"))
            && !compact.contains("&&");
        return eq_bool;
    }
    if matches!(macro_name, "assert_ne" | "debug_assert_ne") {
        return (compact.contains(".is_err(),true") || compact.contains(".is_ok(),false"))
            && !compact.contains("&&");
    }
    if inner.starts_with("matches!(")
        && (inner.contains(",Ok(_))")
            || inner.contains(",Some(_))")
            || inner.contains(",Ok(..))")
            || inner.contains(",Some(..))"))
    {
        return true;
    }
    let has_ok_some = compact.contains(".is_ok()") || compact.contains(".is_some()");
    let has_concrete_cmp = compact.contains("&&")
        || compact.contains("==")
        || compact.contains("!=")
        || compact.contains(">=")
        || compact.contains("<=")
        || compact.contains("matches!(");
    has_ok_some && !has_concrete_cmp
}

struct BlockCallVisitor<'a>(&'a mut BTreeSet<String>);

impl<'ast> Visit<'ast> for BlockCallVisitor<'_> {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(last) = node.path.segments.last() {
            self.0.insert(last.ident.to_string());
        }
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.0.insert(node.method.to_string());
        visit::visit_expr_method_call(self, node);
    }
    fn visit_macro(&mut self, node: &'ast Macro) {
        collect_token_idents(&node.tokens, self.0);
    }
}

pub(super) fn calls_any_prod_symbol(block: &Block, prod_fns: &BTreeSet<String>) -> bool {
    let mut ids = BTreeSet::new();
    BlockCallVisitor(&mut ids).visit_block(block);
    ids.iter()
        .any(|id| prod_fns.contains(id) && !GENERIC_NON_ORACLE_FNS.contains(&id.as_str()))
}

fn collect_token_idents(tokens: &TokenStream, out: &mut BTreeSet<String>) {
    for tt in tokens.clone() {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Group(g) => collect_token_idents(&g.stream(), out),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

pub(super) fn collect_expr_idents(expr: &Expr, out: &mut BTreeSet<String>) {
    struct IdVisitor<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for IdVisitor<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(last) = node.path.segments.last() {
                self.0.insert(last.ident.to_string());
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.0.insert(node.method.to_string());
            visit::visit_expr_method_call(self, node);
        }
    }
    IdVisitor(out).visit_expr(expr);
}

pub(super) fn extract_should_panic_expected(attr: &syn::Attribute) -> Option<String> {
    let body = attr.meta.require_list().ok()?.tokens.to_string();
    let (_, after) = body.split_once("expected")?;
    let (_, quoted) = after.split_once('"')?;
    quoted.split_once('"').map(|(s, _)| s.to_owned())
}
