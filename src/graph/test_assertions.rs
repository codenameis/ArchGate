use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Block, Expr, Pat, Stmt};

use crate::policy::RuleViolation;

use super::normalize::normalize_expr;

pub(super) fn inspect_block_assertions(
    block: &Block,
    literal_bindings: &mut BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let mut valid_count = 0;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if matches!(local.pat, Pat::Wild(_)) && is_matches_macro_expr(&init.expr) {
                        violations.push(RuleViolation {
                            rule_id: "FAKE-TEST-003".to_owned(),
                            line: init.expr.span().start().line,
                            message: "standalone matches!(...) without assert!() is forbidden"
                                .to_owned(),
                        });
                    }
                    valid_count +=
                        inspect_expr_assertions(&init.expr, literal_bindings, helpers, violations);
                    if let Some((_, diverge)) = &init.diverge {
                        valid_count +=
                            inspect_expr_assertions(diverge, literal_bindings, helpers, violations);
                    }
                    if let Some(ident) = extract_pat_ident(&local.pat) {
                        if expr_has_runtime_symbol(&init.expr, literal_bindings) {
                            literal_bindings.remove(&ident);
                        } else {
                            literal_bindings.insert(ident);
                        }
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                if is_matches_macro_expr(expr) {
                    violations.push(RuleViolation {
                        rule_id: "FAKE-TEST-003".to_owned(),
                        line: expr.span().start().line,
                        message: "standalone matches!(...) without assert!() is forbidden"
                            .to_owned(),
                    });
                } else {
                    valid_count +=
                        inspect_expr_assertions(expr, literal_bindings, helpers, violations);
                }
            }
            Stmt::Macro(m) => {
                valid_count += inspect_macro_assertion(&m.mac, literal_bindings, violations);
            }
            Stmt::Item(_) => {}
        }
    }
    valid_count
}

fn inspect_expr_assertions(
    expr: &Expr,
    literal_bindings: &BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    match expr {
        Expr::Macro(m) => inspect_macro_assertion(&m.mac, literal_bindings, violations),
        Expr::Call(call) => inspect_call_assertion(call, literal_bindings, helpers, violations),
        Expr::Array(e) => e
            .elems
            .iter()
            .map(|x| inspect_expr_assertions(x, literal_bindings, helpers, violations))
            .sum(),
        Expr::Assign(e) => {
            inspect_expr_assertions(&e.left, literal_bindings, helpers, violations)
                + inspect_expr_assertions(&e.right, literal_bindings, helpers, violations)
        }
        Expr::Binary(e) => {
            inspect_expr_assertions(&e.left, literal_bindings, helpers, violations)
                + inspect_expr_assertions(&e.right, literal_bindings, helpers, violations)
        }
        Expr::MethodCall(e) => {
            let mut sum =
                inspect_expr_assertions(&e.receiver, literal_bindings, helpers, violations);
            for arg in &e.args {
                sum += inspect_expr_assertions(arg, literal_bindings, helpers, violations);
            }
            sum
        }
        Expr::Cast(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Field(e) => inspect_expr_assertions(&e.base, literal_bindings, helpers, violations),
        Expr::Index(e) => {
            inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations)
                + inspect_expr_assertions(&e.index, literal_bindings, helpers, violations)
        }
        Expr::Let(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Paren(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Reference(e) => {
            inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations)
        }
        Expr::Try(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Unary(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Group(e) => inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations),
        Expr::Tuple(e) => e
            .elems
            .iter()
            .map(|x| inspect_expr_assertions(x, literal_bindings, helpers, violations))
            .sum(),
        _ => inspect_expr_compound_assertions(expr, literal_bindings, helpers, violations),
    }
}

fn inspect_call_assertion(
    call: &syn::ExprCall,
    literal_bindings: &BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let mut sum = inspect_expr_assertions(&call.func, literal_bindings, helpers, violations);
    for arg in &call.args {
        sum += inspect_expr_assertions(arg, literal_bindings, helpers, violations);
    }
    if let Expr::Path(p) = &*call.func
        && let Some(last) = p.path.segments.last()
    {
        let callee = last.ident.to_string();
        if let Some(&is_valid) = helpers.get(&callee) {
            if is_valid {
                sum += 1;
            } else {
                violations.push(RuleViolation {
                    rule_id: "FAKE-TEST-005".to_owned(),
                    line: call.span().start().line,
                    message: format!(
                        "verification helper `{callee}` contains no valid runtime assertion"
                    ),
                });
            }
        }
    }
    sum
}

fn inspect_nested_block(
    block: &Block,
    literal_bindings: &BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let mut nested = literal_bindings.clone();
    inspect_block_assertions(block, &mut nested, helpers, violations)
}

fn inspect_expr_compound_assertions(
    expr: &Expr,
    literal_bindings: &BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    match expr {
        Expr::Block(b) => inspect_nested_block(&b.block, literal_bindings, helpers, violations),
        Expr::Async(e) => inspect_nested_block(&e.block, literal_bindings, helpers, violations),
        Expr::Unsafe(e) => inspect_nested_block(&e.block, literal_bindings, helpers, violations),
        Expr::TryBlock(e) => inspect_nested_block(&e.block, literal_bindings, helpers, violations),
        Expr::Loop(e) => inspect_nested_block(&e.body, literal_bindings, helpers, violations),
        Expr::If(e) => {
            let mut sum = inspect_expr_assertions(&e.cond, literal_bindings, helpers, violations);
            sum += inspect_nested_block(&e.then_branch, literal_bindings, helpers, violations);
            if let Some((_, else_br)) = &e.else_branch {
                sum += inspect_expr_assertions(else_br, literal_bindings, helpers, violations);
            }
            sum
        }
        Expr::ForLoop(e) => {
            inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations)
                + inspect_nested_block(&e.body, literal_bindings, helpers, violations)
        }
        Expr::While(e) => {
            inspect_expr_assertions(&e.cond, literal_bindings, helpers, violations)
                + inspect_nested_block(&e.body, literal_bindings, helpers, violations)
        }
        Expr::Match(e) => {
            let mut sum = inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations);
            for arm in &e.arms {
                if let Some((_, guard)) = &arm.guard {
                    sum += inspect_expr_assertions(guard, literal_bindings, helpers, violations);
                }
                sum += inspect_expr_assertions(&arm.body, literal_bindings, helpers, violations);
            }
            sum
        }
        Expr::Closure(e) => inspect_expr_assertions(&e.body, literal_bindings, helpers, violations),
        Expr::Range(e) => {
            let start = e.start.as_ref().map_or(0, |s| {
                inspect_expr_assertions(s, literal_bindings, helpers, violations)
            });
            let end = e.end.as_ref().map_or(0, |x| {
                inspect_expr_assertions(x, literal_bindings, helpers, violations)
            });
            start + end
        }
        Expr::Repeat(e) => {
            inspect_expr_assertions(&e.expr, literal_bindings, helpers, violations)
                + inspect_expr_assertions(&e.len, literal_bindings, helpers, violations)
        }
        Expr::Return(e) => e.expr.as_ref().map_or(0, |v| {
            inspect_expr_assertions(v, literal_bindings, helpers, violations)
        }),
        Expr::Struct(e) => {
            let mut sum: usize = e
                .fields
                .iter()
                .map(|f| inspect_expr_assertions(&f.expr, literal_bindings, helpers, violations))
                .sum();
            if let Some(rest) = &e.rest {
                sum += inspect_expr_assertions(rest, literal_bindings, helpers, violations);
            }
            sum
        }
        _ => 0,
    }
}

fn inspect_macro_assertion(
    mac: &syn::Macro,
    literal_bindings: &BTreeSet<String>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let Some(last) = mac.path.segments.last() else {
        return 0;
    };
    let name = last.ident.to_string();
    let is_eq_or_ne = matches!(
        name.as_str(),
        "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne"
    );
    let is_bool_assert = matches!(name.as_str(), "assert" | "debug_assert");
    if !is_eq_or_ne && !is_bool_assert {
        return 0;
    }

    let Ok(args) = mac.parse_body_with(Punctuated::<Expr, syn::Token![,]>::parse_terminated) else {
        return 0;
    };
    let line = mac.span().start().line;
    let mut iter = args.iter();
    if is_eq_or_ne {
        let (Some(lhs), Some(rhs)) = (iter.next(), iter.next()) else {
            return 0;
        };
        if (name == "assert_eq" || name == "debug_assert_eq")
            && normalize_expr(lhs) == normalize_expr(rhs)
        {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-004".to_owned(),
                line,
                message: format!("tautological {name}!(X, X) assertion"),
            });
            return 0;
        }
        if !expr_has_runtime_symbol(lhs, literal_bindings)
            && !expr_has_runtime_symbol(rhs, literal_bindings)
        {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-002".to_owned(),
                line,
                message: format!("constant-only {name}! assertion has no runtime symbol"),
            });
            return 0;
        }
        return 1;
    }

    let Some(cond) = iter.next() else {
        return 0;
    };
    if !expr_has_runtime_symbol(cond, literal_bindings) {
        violations.push(RuleViolation {
            rule_id: "FAKE-TEST-002".to_owned(),
            line,
            message: format!("constant-only {name}! assertion has no runtime symbol"),
        });
        return 0;
    }
    1
}

fn expr_has_runtime_symbol(expr: &Expr, literal_bindings: &BTreeSet<String>) -> bool {
    match expr {
        Expr::Lit(_) => false,
        Expr::Path(p) => {
            if let Some(ident) = p.path.get_ident() {
                !literal_bindings.contains(&ident.to_string())
            } else {
                true
            }
        }
        Expr::Unary(u) => expr_has_runtime_symbol(&u.expr, literal_bindings),
        Expr::Binary(b) => {
            expr_has_runtime_symbol(&b.left, literal_bindings)
                || expr_has_runtime_symbol(&b.right, literal_bindings)
        }
        Expr::Paren(p) => expr_has_runtime_symbol(&p.expr, literal_bindings),
        Expr::Group(g) => expr_has_runtime_symbol(&g.expr, literal_bindings),
        Expr::Cast(c) => expr_has_runtime_symbol(&c.expr, literal_bindings),
        Expr::Reference(r) => expr_has_runtime_symbol(&r.expr, literal_bindings),
        Expr::Tuple(t) => t
            .elems
            .iter()
            .any(|el| expr_has_runtime_symbol(el, literal_bindings)),
        Expr::Array(a) => a
            .elems
            .iter()
            .any(|el| expr_has_runtime_symbol(el, literal_bindings)),
        Expr::Macro(m) if is_matches_macro_expr(expr) => m
            .mac
            .parse_body_with(Punctuated::<Expr, syn::Token![,]>::parse_terminated)
            .ok()
            .and_then(|args| args.into_iter().next())
            .is_none_or(|scrutinee| expr_has_runtime_symbol(&scrutinee, literal_bindings)),
        _ => true,
    }
}

fn is_matches_macro_expr(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Macro(m) if m.mac.path.segments.last().is_some_and(|s| s.ident == "matches")
    )
}

fn extract_pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => extract_pat_ident(&pt.pat),
        _ => None,
    }
}
