use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Pat, Stmt, UnOp};

use super::fn_mutation::is_compound_assign_op;
use super::normalize::normalize_expr;
use super::summary::RuleViolation;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HelperEvalMode {
    Strict,
    FixedPointPass,
}

const FAKE_TEST_003_MSG: &str = "standalone matches!(...) without assert!() is forbidden";

const SLICE_MUT_METHODS: &[&str] = &[
    "fill",
    "fill_with",
    "copy_from_slice",
    "clone_from_slice",
    "swap",
    "reverse",
    "sort",
    "sort_unstable",
    "rotate_left",
    "rotate_right",
];

struct AssertionVisitor<'a> {
    literal_bindings: BTreeSet<String>,
    mut_locals: BTreeSet<String>,
    declared_stack: Vec<BTreeMap<String, (bool, bool)>>,
    runtime_control_depth: usize,
    eval_mode: HelperEvalMode,
    helpers: &'a BTreeMap<String, bool>,
    violations: &'a mut Vec<RuleViolation>,
    valid_count: usize,
}

impl AssertionVisitor<'_> {
    fn push_rule(&mut self, rule_id: &str, line: usize, message: impl Into<String>) {
        push_macro_viol(self.violations, rule_id, line, message.into());
    }

    fn record_declared(&mut self, ident: &str) {
        if let Some(frame) = self.declared_stack.last_mut() {
            frame.entry(ident.to_owned()).or_insert((
                self.literal_bindings.contains(ident),
                self.mut_locals.contains(ident),
            ));
        }
    }

    fn with_scoped_decls(&mut self, f: impl FnOnce(&mut Self)) {
        self.declared_stack.push(BTreeMap::new());
        f(self);
        if let Some(declared) = self.declared_stack.pop() {
            for (name, (was_lit, was_mut)) in declared {
                set_membership(&mut self.literal_bindings, &name, was_lit);
                set_membership(&mut self.mut_locals, &name, was_mut);
            }
        }
    }

    fn bind_runtime_pat(&mut self, pat: &Pat) {
        if let Some((ident, is_mut)) = extract_pat_ident_mut(pat) {
            self.record_declared(&ident);
            self.literal_bindings.remove(&ident);
            set_membership(&mut self.mut_locals, &ident, is_mut);
        }
    }

    fn visit_under_runtime_ctrl(&mut self, is_runtime: bool, f: impl FnOnce(&mut Self)) {
        if is_runtime {
            self.runtime_control_depth += 1;
        }
        f(self);
        if is_runtime {
            self.runtime_control_depth -= 1;
        }
    }

    fn visit_guarded(&mut self, guard: &Expr, f: impl FnOnce(&mut Self)) {
        self.visit_expr(guard);
        let rt = expr_has_runtime_symbol(guard, &self.literal_bindings);
        self.visit_under_runtime_ctrl(rt, f);
    }

    fn visit_control_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::If(e) => self.visit_guarded(&e.cond, |vis| {
                vis.visit_block(&e.then_branch);
                if let Some((_, el)) = &e.else_branch {
                    vis.visit_expr(el);
                }
            }),
            Expr::Match(m) => self.visit_guarded(&m.expr, |vis| {
                m.arms.iter().for_each(|arm| vis.visit_arm(arm));
            }),
            Expr::While(w) => self.visit_guarded(&w.cond, |vis| vis.visit_block(&w.body)),
            Expr::ForLoop(fl) => self.visit_guarded(&fl.expr, |vis| {
                vis.with_scoped_decls(|v| {
                    v.bind_runtime_pat(&fl.pat);
                    v.visit_block(&fl.body);
                });
            }),
            Expr::Loop(lp) => self.visit_under_runtime_ctrl(true, |vis| vis.visit_block(&lp.body)),
            Expr::Closure(cl) => self.with_scoped_decls(|vis| {
                cl.inputs.iter().for_each(|pat| vis.bind_runtime_pat(pat));
                vis.visit_under_runtime_ctrl(true, |v| v.visit_expr(&cl.body));
            }),
            _ => {}
        }
    }

    fn apply_mut_effect(&mut self, target: &Expr, rhs: &Expr, allow_lit_reinsert: bool) {
        let Some(root) = extract_place_root_ident(target) else {
            return;
        };
        if self.runtime_control_depth > 0 || expr_has_runtime_symbol(rhs, &self.literal_bindings) {
            self.literal_bindings.remove(&root);
        } else if allow_lit_reinsert
            && matches!(unwrap_parens(target), Expr::Path(p) if p.path.get_ident().is_some())
        {
            self.literal_bindings.insert(root);
        }
    }

    fn handle_local_stmt(&mut self, local: &syn::Local) {
        let Some(init) = &local.init else {
            return;
        };
        if matches!(local.pat, Pat::Wild(_)) && is_discarded_matches_expr(&init.expr) {
            self.push_rule(
                "FAKE-TEST-003",
                init.expr.span().start().line,
                FAKE_TEST_003_MSG,
            );
        }
        self.visit_expr(&init.expr);
        if let Some((_, diverge)) = &init.diverge {
            self.visit_expr(diverge);
        }
        if let Some((ident, is_mut)) = extract_pat_ident_mut(&local.pat) {
            self.record_declared(&ident);
            let has_rt = expr_has_runtime_symbol(&init.expr, &self.literal_bindings);
            set_membership(&mut self.literal_bindings, &ident, !has_rt);
            set_membership(&mut self.mut_locals, &ident, is_mut);
        }
    }

    fn check_helper_call(&mut self, call: &syn::ExprCall) {
        if let Expr::Path(p) = &*call.func
            && let Some(last) = p.path.segments.last()
        {
            let callee = last.ident.to_string();
            if let Some(&is_valid) = self.helpers.get(&callee) {
                if is_valid {
                    self.valid_count += 1;
                } else if self.eval_mode == HelperEvalMode::Strict {
                    self.push_rule(
                        "FAKE-TEST-005",
                        call.span().start().line,
                        format!(
                            "verification helper `{callee}` contains no valid runtime assertion"
                        ),
                    );
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for AssertionVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        self.with_scoped_decls(|vis| {
            for stmt in &block.stmts {
                vis.visit_stmt(stmt);
            }
        });
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Local(local) => self.handle_local_stmt(local),
            Stmt::Expr(expr, semi) => {
                if semi.is_some() && is_discarded_matches_expr(expr) {
                    self.push_rule("FAKE-TEST-003", expr.span().start().line, FAKE_TEST_003_MSG);
                }
                self.visit_expr(expr);
            }
            Stmt::Macro(m) => {
                if m.semi_token.is_some() && is_matches_macro(&m.mac) {
                    self.push_rule(
                        "FAKE-TEST-003",
                        m.mac.span().start().line,
                        FAKE_TEST_003_MSG,
                    );
                }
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
                self.check_helper_call(call);
                visit::visit_expr_call(self, call);
            }
            Expr::Assign(assign) => {
                self.visit_expr(&assign.right);
                self.apply_mut_effect(&assign.left, &assign.right, true);
                self.visit_expr(&assign.left);
            }
            Expr::Binary(bin) if is_compound_assign_op(&bin.op) => {
                self.visit_expr(&bin.right);
                self.apply_mut_effect(&bin.left, &bin.right, false);
                self.visit_expr(&bin.left);
            }
            Expr::Reference(r) => {
                if r.mutability.is_some()
                    && let Some(root) = extract_place_root_ident(&r.expr)
                {
                    self.literal_bindings.remove(&root);
                }
                self.visit_expr(&r.expr);
            }
            Expr::MethodCall(mc) => {
                if SLICE_MUT_METHODS.contains(&mc.method.to_string().as_str())
                    && let Some(root) = extract_place_root_ident(&mc.receiver)
                    && self.mut_locals.contains(&root)
                {
                    self.literal_bindings.remove(&root);
                }
                visit::visit_expr_method_call(self, mc);
            }
            Expr::If(_)
            | Expr::Match(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
            | Expr::Loop(_)
            | Expr::Closure(_) => self.visit_control_expr(expr),
            _ => visit::visit_expr(self, expr),
        }
    }
}

pub(super) fn inspect_block_assertions(
    block: &Block,
    literal_bindings: &mut BTreeSet<String>,
    helpers: &BTreeMap<String, bool>,
    eval_mode: HelperEvalMode,
    violations: &mut Vec<RuleViolation>,
) -> usize {
    let mut visitor = AssertionVisitor {
        literal_bindings: literal_bindings.clone(),
        mut_locals: BTreeSet::new(),
        declared_stack: Vec::new(),
        runtime_control_depth: 0,
        eval_mode,
        helpers,
        violations,
        valid_count: 0,
    };
    visitor.visit_block(block);
    visitor.valid_count
}

fn push_macro_viol(violations: &mut Vec<RuleViolation>, rule_id: &str, line: usize, msg: String) {
    violations.push(RuleViolation {
        rule_id: rule_id.to_owned(),
        line,
        message: msg,
        subkind: String::new(),
    });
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
    let has_runtime = if is_eq_or_ne {
        let (Some(lhs), Some(rhs)) = (iter.next(), iter.next()) else {
            return 0;
        };
        if (name == "assert_eq" || name == "debug_assert_eq")
            && normalize_expr(lhs) == normalize_expr(rhs)
        {
            push_macro_viol(
                violations,
                "FAKE-TEST-004",
                line,
                format!("tautological {name}!(X, X) assertion"),
            );
            return 0;
        }
        expr_has_runtime_symbol(lhs, literal_bindings)
            || expr_has_runtime_symbol(rhs, literal_bindings)
    } else {
        let Some(cond) = iter.next() else {
            return 0;
        };
        expr_has_runtime_symbol(cond, literal_bindings)
    };
    if !has_runtime {
        push_macro_viol(
            violations,
            "FAKE-TEST-002",
            line,
            format!("constant-only {name}! assertion has no runtime symbol"),
        );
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
        Expr::Let(el) => expr_has_runtime_symbol(&el.expr, literal_bindings),
        Expr::Macro(m) if is_matches_macro_expr(expr) => m
            .mac
            .parse_body_with(Punctuated::<Expr, syn::Token![,]>::parse_terminated)
            .ok()
            .and_then(|args| args.into_iter().next())
            .is_none_or(|scrutinee| expr_has_runtime_symbol(&scrutinee, literal_bindings)),
        _ => true,
    }
}

fn is_matches_macro(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| s.ident == "matches")
}

fn is_matches_macro_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Macro(m) if is_matches_macro(&m.mac))
}

fn is_discarded_matches_expr(mut expr: &Expr) -> bool {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Block(b) => {
                let Some(Stmt::Expr(tail, None)) = b.block.stmts.last() else {
                    return false;
                };
                expr = tail;
            }
            _ => return is_matches_macro_expr(expr),
        }
    }
}

fn unwrap_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn extract_place_root_ident(mut expr: &Expr) -> Option<String> {
    loop {
        expr = match unwrap_parens(expr) {
            Expr::Path(p) => return p.path.get_ident().map(ToString::to_string),
            Expr::Field(ef) => &ef.base,
            Expr::Index(ei) => &ei.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => &u.expr,
            _ => return None,
        };
    }
}

fn extract_pat_ident_mut(pat: &Pat) -> Option<(String, bool)> {
    match pat {
        Pat::Ident(pi) => Some((pi.ident.to_string(), pi.mutability.is_some())),
        Pat::Type(pt) => extract_pat_ident_mut(&pt.pat),
        _ => None,
    }
}

fn set_membership(set: &mut BTreeSet<String>, key: &str, present: bool) {
    if present {
        set.insert(key.to_owned());
    } else {
        set.remove(key);
    }
}
