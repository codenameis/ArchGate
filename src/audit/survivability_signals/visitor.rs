use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, Item, Lit, Macro, Pat, Stmt};

use super::super::match_cqs_signals::{arm_is_thin_wildcard_dispatch, push_sig};
use super::super::rm_signals::{block_always_diverges, is_compound_assign_op};
use super::super::signals::SignalFinding;
use super::predicates::{
    ClampCheckCtx, clamp_peer_bound, collect_finite_guards, collect_hash_struct_wildcard_lines,
    collect_order_guards, cond_has_let, expr_is_guaranteed_finite_if, expr_is_mut_guard,
    expr_root_name, find_mem_take_scratch, float_guard_var_name, is_clamp_ordered,
    is_float_literal, is_int_expr, local_ident, pat_has_int_type, pat_is_err_or_none,
    strip_wrappers,
};
use super::scopes::{
    SurvScopes, apply_cond_muts, collect_cond_guards, collect_pat_nan_locals, enter_inner_scope,
    extend_guards, invalidate_none_for_call_args, invalidate_none_for_method,
    invalidate_surv_guards_only, is_guard_drop_method, is_unguarded_deref_target, merge_reassigned,
    record_assign_invalidation, replay_reassigned, shadow_let_ids, shadow_pat_idents,
};

pub(super) struct ProdSurvVisitor<'a> {
    pub(super) rel_path: &'a str,
    pub(super) fn_name: &'a str,
    pub(super) is_hash_fn: bool,
    pub(super) file_consts: &'a BTreeMap<String, f64>,
    pub(super) scopes: SurvScopes,
    pub(super) bench_bool_calls: BTreeMap<String, BTreeSet<bool>>,
    pub(super) error_depth: usize,
    pub(super) findings: &'a mut Vec<SignalFinding>,
}

impl ProdSurvVisitor<'_> {
    fn emit(&mut self, rule: &str, line: usize, detail: String, msg: String) {
        push_sig(self.findings, rule, self.rel_path, line, detail, msg);
    }

    fn is_render_like(&self) -> bool {
        ["render", "draw", "emit", "paint", "flush"]
            .iter()
            .any(|k| self.fn_name.contains(k))
    }

    fn check_bench_call(
        &mut self,
        callee: &str,
        args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    ) {
        if !self.fn_name.starts_with("bench_") {
            return;
        }
        for arg in args {
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Bool(b), ..
            }) = strip_wrappers(arg)
            {
                self.bench_bool_calls
                    .entry(callee.to_owned())
                    .or_default()
                    .insert(b.value);
            }
        }
    }

    fn check_mem_take_scratch(&mut self, node: &syn::ExprCall) {
        if self.is_render_like()
            && let Some(target) = find_mem_take_scratch(node)
        {
            let msg =
                format!("`std::mem::take` on `{target}` inside render path drains capacity to 0");
            self.emit(
                "SIG-FAKE-PERF-002",
                node.span().start().line,
                format!("mem::take({target})"),
                msg,
            );
        }
    }

    fn check_inverted_float_guard(&mut self, node: &syn::ExprBinary) {
        if !matches!(node.op, BinOp::Le(_) | BinOp::Lt(_)) || !is_float_literal(&node.right) {
            return;
        }
        let Some(var) = float_guard_var_name(&node.left) else {
            return;
        };
        if !self.scopes.finite_guarded_vars.contains(&var) {
            let msg = format!("float guard on `{var}` lacks `.is_finite()` check");
            self.emit(
                "SIG-FLOAT-NAN-GUARD-001",
                node.span().start().line,
                format!("{var}<=const"),
                msg,
            );
        }
    }

    fn check_dynamic_clamp(&mut self, node: &syn::ExprMethodCall) {
        if node.method != "clamp" || node.args.len() != 2 {
            return;
        }
        let mut iter = node.args.iter();
        let (Some(lo), Some(hi)) = (iter.next(), iter.next()) else {
            return;
        };
        let ctx = ClampCheckCtx {
            ordered: &self.scopes.ordered_clamp_locals,
            ordered_pairs: &self.scopes.ordered_pairs,
            finite_vars: &self.scopes.finite_guarded_vars,
            int_locals: &self.scopes.int_locals,
            nan_locals: &self.scopes.nan_locals,
            bound_locals: &self.scopes.bound_locals,
            file_consts: self.file_consts,
        };
        if !is_clamp_ordered(&ctx, &node.receiver, lo, hi) {
            self.emit(
                "SIG-FLOAT-NAN-GUARD-001",
                node.method.span().start().line,
                "dynamic_clamp".to_owned(),
                "`.clamp(lo, hi)` with dynamic bounds risks panic on `lo > hi` or `NaN`".to_owned(),
            );
        }
    }

    fn check_hash_struct_pat(&mut self, pat: &Pat) {
        if !self.is_hash_fn {
            return;
        }
        let mut lines = Vec::new();
        collect_hash_struct_wildcard_lines(pat, &mut lines);
        for line in lines {
            let msg = format!(
                "`..` struct pattern wildcard inside `{}` risks omitting hash fields",
                self.fn_name
            );
            self.emit(
                "SIG-HASH-WILDCARD-001",
                line,
                "hash_wildcard".to_owned(),
                msg,
            );
        }
    }
}

fn with_isolated_scope(
    v: &mut ProdSurvVisitor<'_>,
    keep_hash: bool,
    f: impl FnOnce(&mut ProdSurvVisitor<'_>),
) {
    let saved = (v.error_depth, v.is_hash_fn, std::mem::take(&mut v.scopes));
    v.error_depth = 0;
    if !keep_hash {
        v.is_hash_fn = false;
    }
    f(v);
    (v.error_depth, v.is_hash_fn, v.scopes) = saved;
}

fn visit_loop_body(
    v: &mut ProdSurvVisitor<'_>,
    cond: Option<&Expr>,
    body: &Block,
    setup: impl FnOnce(&mut ProdSurvVisitor<'_>),
) {
    let saved = enter_inner_scope(&mut v.scopes);
    v.scopes.none_guarded_vars.clear();
    if let Some(c) = cond {
        v.visit_expr(c);
    }
    setup(v);
    v.visit_block(body);
    let inner_mut = std::mem::take(&mut v.scopes.reassigned_outer);
    v.scopes = saved;
    replay_reassigned(&mut v.scopes, inner_mut);
}

impl<'ast> Visit<'ast> for ProdSurvVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        with_isolated_scope(self, false, |this| visit::visit_item(this, node));
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        for p in &node.inputs {
            self.check_hash_struct_pat(p);
        }
        let outer_bounds = self.scopes.bound_locals.clone();
        with_isolated_scope(self, true, |this| {
            this.scopes.bound_locals = outer_bounds;
            for p in &node.inputs {
                shadow_pat_idents(&mut this.scopes, p);
            }
            visit::visit_expr_closure(this, node);
        });
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let saved = enter_inner_scope(&mut self.scopes);
        for stmt in &node.stmts {
            let prev_mut = std::mem::take(&mut self.scopes.reassigned_outer);
            self.visit_stmt(stmt);
            let stmt_mut = std::mem::take(&mut self.scopes.reassigned_outer);
            if let Stmt::Expr(Expr::If(e), _) = stmt
                && e.else_branch.is_none()
                && block_always_diverges(&e.then_branch)
            {
                let cg = collect_cond_guards(&e.cond);
                extend_guards(&mut self.scopes, cg.finite_neg, cg.none_neg, cg.order_neg);
                for (name, is_nan) in &stmt_mut {
                    invalidate_surv_guards_only(&mut self.scopes, name);
                    if *is_nan {
                        self.scopes.nan_locals.insert(name.clone());
                    }
                }
            }
            self.scopes.reassigned_outer = prev_mut;
            merge_reassigned(&mut self.scopes.reassigned_outer, stmt_mut);
        }
        let inner_mut = std::mem::take(&mut self.scopes.reassigned_outer);
        self.scopes = saved;
        replay_reassigned(&mut self.scopes, inner_mut);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let Stmt::Local(local) = stmt else {
            match stmt {
                Stmt::Item(Item::Const(c)) => {
                    self.scopes.bound_locals.insert(c.ident.to_string());
                }
                Stmt::Item(Item::Static(s)) => {
                    self.scopes.bound_locals.insert(s.ident.to_string());
                }
                _ => {}
            }
            return visit::visit_stmt(self, stmt);
        };
        self.check_hash_struct_pat(&local.pat);
        if let Some(init) = &local.init {
            self.visit_expr(&init.expr);
            if let Some((_, div)) = &init.diverge {
                self.error_depth += 1;
                self.visit_expr(div);
                self.error_depth = self.error_depth.saturating_sub(1);
            }
        }
        let mut pat_nans = Vec::new();
        let init_is_int = local
            .init
            .as_ref()
            .is_some_and(|i| is_int_expr(&i.expr, &self.scopes.int_locals));
        let init_is_finite_if = local.init.as_ref().is_some_and(|i| {
            expr_is_guaranteed_finite_if(
                &i.expr,
                &self.scopes.finite_guarded_vars,
                self.file_consts,
                &self.scopes.bound_locals,
            )
        });
        let pat_is_int = pat_has_int_type(&local.pat);
        if let Some(init) = &local.init {
            collect_pat_nan_locals(
                &local.pat,
                &init.expr,
                &self.scopes.nan_locals,
                &mut pat_nans,
            );
        }
        shadow_pat_idents(&mut self.scopes, &local.pat);
        self.scopes.nan_locals.extend(pat_nans);
        if let Some(name) = local_ident(&local.pat) {
            if pat_is_int || init_is_int {
                self.scopes.int_locals.insert(name.clone());
            }
            if init_is_finite_if {
                self.scopes.finite_guarded_vars.insert(name);
            }
        }
        if let Some(init) = &local.init
            && let Some(name) = local_ident(&local.pat)
        {
            if let Some(peer) =
                clamp_peer_bound(&init.expr, self.file_consts, &self.scopes.bound_locals)
            {
                self.scopes.ordered_clamp_locals.insert(name.clone(), peer);
            }
            if expr_is_mut_guard(&init.expr) {
                if let Expr::MethodCall(mc) = strip_wrappers(&init.expr) {
                    let src = expr_root_name(&mc.receiver);
                    if !src.is_empty() {
                        self.scopes
                            .guard_sources
                            .entry(name.clone())
                            .or_default()
                            .insert(src);
                    }
                }
                self.scopes.active_mut_guards.insert(name);
            }
        }
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let mut arm_muts = BTreeMap::new();
        for arm in &node.arms {
            let saved = enter_inner_scope(&mut self.scopes);
            if !arm_is_thin_wildcard_dispatch(&node.expr, arm) {
                self.check_hash_struct_pat(&arm.pat);
            }
            shadow_pat_idents(&mut self.scopes, &arm.pat);
            let entered = pat_is_err_or_none(&arm.pat);
            self.error_depth += usize::from(entered);
            if let Some((_, g)) = &arm.guard {
                self.visit_expr(g);
            }
            self.visit_expr(&arm.body);
            self.error_depth = self.error_depth.saturating_sub(usize::from(entered));
            merge_reassigned(
                &mut arm_muts,
                std::mem::take(&mut self.scopes.reassigned_outer),
            );
            self.scopes = saved;
        }
        replay_reassigned(&mut self.scopes, arm_muts);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let cg = collect_cond_guards(&node.cond);
        let pre_mut = std::mem::take(&mut self.scopes.reassigned_outer);
        self.visit_expr(&node.cond);
        let cond_mut = std::mem::take(&mut self.scopes.reassigned_outer);
        let saved = enter_inner_scope(&mut self.scopes);
        extend_guards(&mut self.scopes, cg.finite_pos, cg.none_pos, cg.order_pos);
        apply_cond_muts(&mut self.scopes, &cond_mut);
        shadow_let_ids(&mut self.scopes, &node.cond);
        self.visit_block(&node.then_branch);
        let mut branch_muts = std::mem::take(&mut self.scopes.reassigned_outer);
        self.scopes = saved;
        if let Some((_, else_expr)) = &node.else_branch {
            let saved_else = enter_inner_scope(&mut self.scopes);
            extend_guards(&mut self.scopes, cg.finite_neg, cg.none_neg, cg.order_neg);
            apply_cond_muts(&mut self.scopes, &cond_mut);
            let entered = cond_has_let(&node.cond);
            self.error_depth += usize::from(entered);
            self.visit_expr(else_expr);
            self.error_depth = self.error_depth.saturating_sub(usize::from(entered));
            merge_reassigned(
                &mut branch_muts,
                std::mem::take(&mut self.scopes.reassigned_outer),
            );
            self.scopes = saved_else;
        }
        self.scopes.reassigned_outer = pre_mut;
        merge_reassigned(&mut branch_muts, cond_mut);
        replay_reassigned(&mut self.scopes, branch_muts);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.check_hash_struct_pat(&node.pat);
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        visit_loop_body(self, Some(&node.cond), &node.body, |v| {
            shadow_let_ids(&mut v.scopes, &node.cond);
        });
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.check_hash_struct_pat(&node.pat);
        self.visit_expr(&node.expr);
        visit_loop_body(self, None, &node.body, |v| {
            shadow_pat_idents(&mut v.scopes, &node.pat);
        });
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        visit_loop_body(self, None, &node.body, |_| {});
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if self.error_depth > 0
            && mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "unreachable")
        {
            self.emit(
                "CHEAT-UNREACHABLE-001",
                mac.span().start().line,
                "unreachable_in_error_branch".to_owned(),
                "`unreachable!()` inside `Err`/`None`/`else` branch evades `clippy::panic`"
                    .to_owned(),
            );
        }
        visit::visit_macro(self, mac);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        self.check_inverted_float_guard(node);
        if is_compound_assign_op(&node.op) {
            self.visit_expr(&node.right);
            self.visit_expr(&node.left);
            record_assign_invalidation(&mut self.scopes, &node.left, &node.right);
            return;
        }
        if matches!(node.op, BinOp::And(_) | BinOp::Or(_)) {
            let pre_mut = std::mem::take(&mut self.scopes.reassigned_outer);
            self.visit_expr(&node.left);
            let lhs_mut = std::mem::take(&mut self.scopes.reassigned_outer);
            let saved = enter_inner_scope(&mut self.scopes);
            let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
            collect_finite_guards(&node.left, &mut pos, &mut neg);
            let (mut o_pos, mut o_neg) = (BTreeSet::new(), BTreeSet::new());
            collect_order_guards(&node.left, &mut o_pos, &mut o_neg);
            let is_and = matches!(node.op, BinOp::And(_));
            self.scopes
                .finite_guarded_vars
                .extend(if is_and { pos } else { neg });
            self.scopes
                .ordered_pairs
                .extend(if is_and { o_pos } else { o_neg });
            apply_cond_muts(&mut self.scopes, &lhs_mut);
            if is_and {
                shadow_let_ids(&mut self.scopes, &node.left);
            }
            self.visit_expr(&node.right);
            let mut both_mut = std::mem::take(&mut self.scopes.reassigned_outer);
            self.scopes = saved;
            self.scopes.reassigned_outer = pre_mut;
            merge_reassigned(&mut both_mut, lhs_mut);
            replay_reassigned(&mut self.scopes, both_mut);
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.visit_expr(&node.right);
        if let Expr::Unary(u) = &*node.left
            && matches!(u.op, syn::UnOp::Deref(_))
            && is_unguarded_deref_target(&self.scopes, &expr_root_name(&u.expr))
        {
            self.emit(
                "SIG-REFCELL-DROP-001",
                node.span().start().line,
                "deref_overwrite_under_guard".to_owned(),
                "overwriting `*target` under `borrow_mut`/`lock` guard runs `T::drop`".to_owned(),
            );
        }
        self.visit_expr(&node.left);
        record_assign_invalidation(&mut self.scopes, &node.left, &node.right);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.check_mem_take_scratch(node);
        if let Expr::Path(ep) = &*node.func {
            let name = ep
                .path
                .segments
                .last()
                .map_or_else(String::new, |s| s.ident.to_string());
            if name == "drop"
                && let Some(Expr::Path(ap)) = node.args.first().map(strip_wrappers)
                && let Some(id) = ap.path.get_ident()
            {
                let id_s = id.to_string();
                if !self.scopes.shadowed_guards.contains(&id_s) {
                    self.scopes.active_mut_guards.remove(&id_s);
                    self.scopes.guard_sources.remove(&id_s);
                }
            } else {
                self.check_bench_call(&name, &node.args);
            }
        }
        visit::visit_expr_call(self, node);
        invalidate_none_for_call_args(&mut self.scopes, &node.args);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        self.check_dynamic_clamp(node);
        self.check_bench_call(&method, &node.args);
        let recv_root = expr_root_name(&node.receiver);
        if is_guard_drop_method(&self.scopes, &recv_root, &method) {
            let msg = format!("`.{method}()` under `borrow_mut`/`lock` guard runs `T::drop`");
            self.emit(
                "SIG-REFCELL-DROP-001",
                node.method.span().start().line,
                format!("{method}_under_guard"),
                msg,
            );
        }
        visit::visit_expr_method_call(self, node);
        invalidate_none_for_method(&mut self.scopes, &method, &node.receiver);
        invalidate_none_for_call_args(&mut self.scopes, &node.args);
    }
}
