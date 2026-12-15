use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Pat, Stmt};

use super::normalize::normalize_expr;
use super::summary::RuleViolation;

struct AssertionVisitor<'a> {
    literal_bindings: BTreeSet<String>,
    helpers: &'a BTreeMap<String, bool>,
    violations: &'a mut Vec<RuleViolation>,
    valid_count: usize,
}

impl<'ast> Visit<'ast> for AssertionVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        let saved = self.literal_bindings.clone();
        for stmt in &block.stmts {
            self.visit_stmt(stmt);
        }
        self.literal_bindings = saved;
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if matches!(local.pat, Pat::Wild(_)) && is_matches_macro_expr(&init.expr) {
                        self.violations.push(RuleViolation {
                            rule_id: "FAKE-TEST-003".to_owned(),
                            line: init.expr.span().start().line,
                            message: "standalone matches!(...) without assert!() is forbidden"
                                .to_owned(),
                            subkind: String::new(),
                        });
                    }
                    self.visit_expr(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.visit_expr(diverge);
                    }
                    if let Some(ident) = extract_pat_ident(&local.pat) {
                        if expr_has_runtime_symbol(&init.expr, &self.literal_bindings) {
                            self.literal_bindings.remove(&ident);
                        } else {
                            self.literal_bindings.insert(ident);
                        }
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                if is_matches_macro_expr(expr) {
                    self.violations.push(RuleViolation {
                        rule_id: "FAKE-TEST-003".to_owned(),
                        line: expr.span().start().line,
                        message: "standalone matches!(...) without assert!() is forbidden"
                            .to_owned(),
                        subkind: String::new(),
                    });
                } else {
                    self.visit_expr(expr);
                }
            }
            Stmt::Macro(m) => {
                self.valid_count +=
                    inspect_macro_assertion(&m.mac, &self.literal_bindings, self.violations);
            }
            Stmt::Item(_) => {}
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Macro(m) => {
                self.valid_count +=
                    inspect_macro_assertion(&m.mac, &self.literal_bindings, self.violations);
            }
            Expr::Call(call) => {
                if let Expr::Path(p) = &*call.func
                    && let Some(last) = p.path.segments.last()
                {
                    let callee = last.ident.to_string();
                    if let Some(&is_valid) = self.helpers.get(&callee) {
                        if is_valid {
                            self.valid_count += 1;
                        } else {
                            self.violations.push(RuleViolation {
                                rule_id: "FAKE-TEST-005".to_owned(),
                                line: call.span().start().line,
                                message: format!(
                                    "verification helper `{callee}` contains no valid runtime assertion"
                                ),
                                subkind: String::new(),
                            });
                        }
                    }
                }
                visit::visit_expr_call(self, call);
            }
            _ => visit::visit_expr(self, expr),
        }
    }
}

pub(super) fn inspect_block_assertions(
    block: &Block,
    literal_bindings: &mut BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let mut visitor = AssertionVisitor {
        literal_bindings: literal_bindings.clone(),
        helpers,
        violations,
        valid_count: 0,
    };
    visitor.visit_block(block);
    visitor.valid_count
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
                subkind: String::new(),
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
                subkind: String::new(),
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
            subkind: String::new(),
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
