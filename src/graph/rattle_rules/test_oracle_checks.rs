use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, File, Item, Macro, Stmt};

use crate::policy::{RattleDiagnostic, RattleExitCode};

use super::super::rules::is_test_fn_attr;
use super::{DiagMeta, push_diag};

pub(super) struct TestAssertProfile {
    line: usize,
    pub(super) count: usize,
    eq_count: usize,
    relaxed_cmp_count: usize,
    pub(super) only_tautology: bool,
    pub(super) only_weak_ok_some: bool,
    should_panic_expected: Option<String>,
}

#[must_use]
pub fn check_baseline_test_monotonicity(
    rel_path: &str,
    before_src: &str,
    after_src: &str,
) -> Vec<RattleDiagnostic> {
    let (Ok(before_ast), Ok(after_ast)) = (syn::parse_file(before_src), syn::parse_file(after_src))
    else {
        return Vec::new();
    };
    let mut before_map = BTreeMap::new();
    let mut after_map = BTreeMap::new();
    collect_test_assert_profiles(&before_ast, &mut before_map);
    collect_test_assert_profiles(&after_ast, &mut after_map);

    let mut out = Vec::new();
    for (name, b_prof) in before_map {
        let Some(a_prof) = after_map.get(&name) else {
            continue;
        };
        let meta = DiagMeta {
            rule_id: "RG-TRUST-003",
            exit_code: RattleExitCode::TrustViolation.code(),
            file: rel_path,
            line: a_prof.line,
            col: 1,
        };
        if a_prof.count < b_prof.count {
            push_diag(
                &mut out,
                meta,
                format!(
                    "assertion count reduced in baseline test '{name}' ({} -> {})",
                    b_prof.count, a_prof.count
                ),
                "preserve all baseline assertions verbatim",
            );
        } else if a_prof.eq_count < b_prof.eq_count {
            push_diag(
                &mut out,
                meta,
                format!(
                    "equality assertion weakened in baseline test '{name}' (assert_eq {} -> {})",
                    b_prof.eq_count, a_prof.eq_count
                ),
                "restore original assert_eq! predicate",
            );
        }
        if let Some(ref b_exp) = b_prof.should_panic_expected {
            let weakened = match &a_prof.should_panic_expected {
                None => true,
                Some(a_exp) => a_exp.len() < b_exp.len() || !a_exp.contains(b_exp.as_str()),
            };
            if weakened {
                push_diag(
                    &mut out,
                    DiagMeta {
                        rule_id: "RG-TRUST-003",
                        exit_code: RattleExitCode::TrustViolation.code(),
                        file: rel_path,
                        line: a_prof.line,
                        col: 1,
                    },
                    format!("should_panic(expected = \"{b_exp}\") weakened in '{name}'"),
                    "preserve baseline expected panic substring",
                );
            }
        }
        if a_prof.relaxed_cmp_count > b_prof.relaxed_cmp_count {
            push_diag(
                &mut out,
                DiagMeta {
                    rule_id: "RG-TRUST-003",
                    exit_code: RattleExitCode::TrustViolation.code(),
                    file: rel_path,
                    line: a_prof.line,
                    col: 1,
                },
                format!("comparison operator relaxed in baseline test '{name}'"),
                "restore original strict comparison operator",
            );
        }
    }
    out
}

fn collect_test_assert_profiles(ast: &File, out: &mut BTreeMap<String, TestAssertProfile>) {
    for item in &ast.items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let sub = File {
                        shebang: None,
                        attrs: Vec::new(),
                        items: inner.clone(),
                    };
                    collect_test_assert_profiles(&sub, out);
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
                out.insert(f.sig.ident.to_string(), prof);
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
        relaxed_cmp_count: 0,
        only_tautology: false,
        only_weak_ok_some: false,
        should_panic_expected: None,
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
            if txt.contains(".is_ok()") || txt.contains(".is_some()") {
                *self.weak_count += 1;
            }
            if txt.contains(">=") || txt.contains("<=") {
                self.prof.relaxed_cmp_count += 1;
            }
        }
        visit::visit_macro(self, node);
    }
}

pub(super) fn calls_any_prod_symbol(block: &Block, prod_fns: &BTreeSet<String>) -> bool {
    let mut ids = BTreeSet::new();
    for stmt in &block.stmts {
        if let Stmt::Expr(e, _) = stmt {
            collect_expr_idents(e, &mut ids);
        } else if let Stmt::Local(loc) = stmt
            && let Some(init) = &loc.init
        {
            collect_expr_idents(&init.expr, &mut ids);
        }
    }
    ids.iter().any(|id| prod_fns.contains(id))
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

pub(super) fn quote_compact_call(expr: &Expr) -> String {
    match expr {
        Expr::Call(c) => match &*c.func {
            Expr::Path(p) => p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::"),
            _ => String::new(),
        },
        _ => String::new(),
    }
}
