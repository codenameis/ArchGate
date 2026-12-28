use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, Lit, Pat, Stmt, Token};

use super::super::hygiene_rules::is_string_type;
use super::super::match_cqs_signals::push_sig;
use super::super::signals::SignalFinding;
use super::scopes::{
    RmSets, collect_local_targets, enter_rm_inner, invalidate_utf8, peel_pat_ref_type,
    peel_type_ref, record_rm_assign, record_rm_mut_target, replay_rm_reassigned, shadow_rm_let_ids,
    shadow_rm_pat,
};
use super::utf8_scan::{
    AstScan, block_always_diverges, collect_utf8_guards, expr_dotted_path, is_compound_assign_op,
    is_safe_utf8_endpoint, pair_rest_index, path_is, safe_utf8_index_target, safe_utf8_iter_target,
    unwrap_expr,
};

const GUARD_METHODS: [&str; 7] = [
    "borrow",
    "borrow_mut",
    "try_borrow",
    "try_borrow_mut",
    "lock",
    "read",
    "write",
];
const REENTRY_METHODS: [&str; 3] = ["dispose", "wake", "wake_by_ref"];
const SHORTCIRCUIT_MUTS: [&str; 6] = ["take", "clear", "remove", "swap_remove", "pop", "replace"];
const STRING_MUT_METHODS: [&str; 11] = [
    "clear",
    "truncate",
    "insert",
    "insert_str",
    "remove",
    "pop",
    "replace_range",
    "drain",
    "retain",
    "push",
    "push_str",
];
const LISTENER_FUNCS: [&str; 4] = ["new", "wrap", "set_event_handler", "add_event_listener"];

pub(super) struct FnRmVisitor<'a> {
    pub(super) rel_path: &'a str,
    pub(super) owner: Option<&'a str>,
    pub(super) str_fields: &'a BTreeMap<(String, String), bool>,
    pub(super) char_boundary_fns: &'a super::WorkspaceCharBoundaryTable<'a>,
    pub(super) sets: RmSets,
    pub(super) findings: &'a mut Vec<SignalFinding>,
}

impl FnRmVisitor<'_> {
    fn emit(&mut self, rule: &str, line: usize, detail: impl Into<String>, msg: impl Into<String>) {
        push_sig(
            self.findings,
            rule,
            self.rel_path,
            line,
            detail.into(),
            msg.into(),
        );
    }

    fn is_tracked_str_target(&self, name: &str) -> bool {
        if self.sets.string_vars.contains(name) {
            return true;
        }
        if let Some(field) = name.strip_prefix("self.")
            && let Some(o) = self.owner
        {
            return self
                .str_fields
                .get(&(o.to_owned(), field.to_owned()))
                .copied()
                .unwrap_or(false);
        }
        false
    }

    fn record_safe_utf8_let_expr(&mut self, pat: &Pat, expr: &Expr, is_option_pat: bool) {
        let Some(idx_name) = (if is_option_pat {
            extract_opt_ident(pat)
        } else {
            peel_pat_ident(pat)
        }) else {
            return;
        };
        let target = safe_utf8_index_target(
            self.rel_path,
            expr,
            self.char_boundary_fns,
            &self.sets.safe_utf8_indices,
            &|p| self.is_tracked_str_target(p),
        );
        if let Some(t) = target {
            self.sets
                .safe_utf8_indices
                .entry(t)
                .or_default()
                .insert(idx_name);
        }
    }

    fn record_safe_utf8_cond(&mut self, cond: &Expr) {
        match unwrap_expr(cond) {
            Expr::Let(el) => self.record_safe_utf8_let_expr(&el.pat, &el.expr, true),
            Expr::Binary(b) if matches!(b.op, BinOp::And(_)) => {
                self.record_safe_utf8_cond(&b.left);
                self.record_safe_utf8_cond(&b.right);
            }
            _ => {}
        }
    }

    fn check_utf8_index(&mut self, node: &syn::ExprIndex) {
        let Expr::Range(range) = &*node.index else {
            return;
        };
        let target = match unwrap_expr(&node.expr) {
            Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string).filter(|n| {
                self.sets.string_vars.contains(n) && !self.sets.utf8_guarded_vars.contains(n)
            }),
            Expr::Field(ef) => match (&ef.member, self.owner) {
                (syn::Member::Named(m), Some(o))
                    if matches!(unwrap_expr(&ef.base), Expr::Path(bp) if bp.path.is_ident("self"))
                        && self
                            .str_fields
                            .get(&(o.to_owned(), m.to_string()))
                            .copied()
                            .unwrap_or(false)
                        && expr_dotted_path(&node.expr)
                            .is_some_and(|p| !self.sets.utf8_guarded_vars.contains(&p)) =>
                {
                    Some(format!("self.{m}"))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(name) = target {
            if matches!(range.limits, syn::RangeLimits::HalfOpen(_))
                && range.start.as_deref().is_none_or(|e| {
                    is_safe_utf8_endpoint(
                        self.rel_path,
                        e,
                        &name,
                        &self.sets.safe_utf8_indices,
                        self.char_boundary_fns,
                    )
                })
                && range.end.as_deref().is_none_or(|e| {
                    is_safe_utf8_endpoint(
                        self.rel_path,
                        e,
                        &name,
                        &self.sets.safe_utf8_indices,
                        self.char_boundary_fns,
                    )
                })
            {
                return;
            }
            self.emit("SIG-UTF8-SLICE-001", node.span().start().line, format!("{name}[..]"), format!("range slice on string `{name}` without `is_char_boundary`/`char_indices` guard risks UTF-8 panic"));
        }
    }

    fn check_rc_closure_args(&mut self, args: &Punctuated<Expr, Token![,]>, label: &str) {
        if self.sets.strong_clones.is_empty() {
            return;
        }
        for arg in args {
            if let Expr::Closure(cl) = unwrap_expr(arg)
                && cl.capture.is_some()
                && let Some(captured) = AstScan::find_ident(&cl.body, &self.sets.strong_clones)
            {
                self.emit("SIG-RC-CYCLE-001", cl.span().start().line, captured.clone(), format!("strong clone `{captured}` captured in `{label}` `move` closure; use `Rc::downgrade`/`Weak` to avoid cycle leaks"));
            }
        }
    }

    fn is_tracked_str_var(&self, expr: &Expr) -> bool {
        matches!(expr, Expr::Path(ep) if ep.path.get_ident().is_some_and(|i| self.sets.string_vars.contains(&i.to_string())))
    }

    fn expr_is_str_like(&self, expr: &Expr) -> bool {
        let e = unwrap_expr(expr);
        if matches!(e, Expr::Lit(l) if matches!(l.lit, Lit::Str(_)))
            || self.is_tracked_str_var(e)
            || matches!(e, Expr::Index(idx) if self.is_tracked_str_var(unwrap_expr(&idx.expr)))
        {
            return true;
        }
        is_str_ctor_or_format(e)
    }

    fn collect_tuple_strs(
        &self,
        pt: &syn::PatTuple,
        et: Option<&syn::ExprTuple>,
        ty: Option<&syn::TypeTuple>,
        out: &mut Vec<String>,
    ) {
        let rest_pos = pt
            .elems
            .iter()
            .position(|p| matches!(peel_pat_ref_type(p), Pat::Rest(_)));
        for (idx, pe) in pt.elems.iter().enumerate() {
            let sub_e = et
                .and_then(|t| {
                    let ri = pair_rest_index(idx, pt.elems.len(), t.elems.len(), rest_pos)?;
                    t.elems.get(ri)
                })
                .map(unwrap_expr);
            let sub_ty = ty
                .and_then(|t| {
                    let ri = pair_rest_index(idx, pt.elems.len(), t.elems.len(), rest_pos)?;
                    t.elems.get(ri)
                })
                .map(peel_type_ref);
            self.collect_pat_elem_strs(pe, sub_e, sub_ty, out);
        }
    }

    fn collect_pat_elem_strs(
        &self,
        pe: &Pat,
        sub_e: Option<&Expr>,
        sub_ty: Option<&syn::Type>,
        out: &mut Vec<String>,
    ) {
        let sub_tuple_ty = sub_ty.and_then(|t| match t {
            syn::Type::Tuple(tt) => Some(tt),
            _ => None,
        });
        match peel_pat_ref_type(pe) {
            Pat::Tuple(sub_p) => {
                let sub_tuple_e = sub_e.and_then(|e| match e {
                    Expr::Tuple(te) => Some(te),
                    _ => None,
                });
                self.collect_tuple_strs(sub_p, sub_tuple_e, sub_tuple_ty, out);
            }
            Pat::Ident(pi) => {
                if sub_ty.is_some_and(is_string_type)
                    || sub_e.is_some_and(|e| self.expr_is_str_like(e))
                {
                    out.push(pi.ident.to_string());
                }
                if let Some((_, sub_pat)) = &pi.subpat {
                    self.collect_pat_elem_strs(sub_pat, sub_e, sub_ty, out);
                }
            }
            _ => {}
        }
    }

    fn track_local(&mut self, local: &syn::Local) {
        let Some(init) = &local.init else {
            shadow_rm_pat(&mut self.sets, &local.pat, true);
            return;
        };
        let e = unwrap_expr(&init.expr);
        let rhs_is_str = self.expr_is_str_like(e);
        let (mut top_ids, mut tuples) = (Vec::new(), Vec::new());
        collect_local_targets(&local.pat, None, &mut top_ids, &mut tuples);
        let et = match e {
            Expr::Tuple(t) => Some(t),
            _ => None,
        };
        let mut tuple_str_ids = Vec::new();
        for (pt, tt) in tuples {
            self.collect_tuple_strs(pt, et, tt, &mut tuple_str_ids);
        }
        shadow_rm_pat(&mut self.sets, &local.pat, true);
        self.sets.string_vars.extend(tuple_str_ids);
        let is_guard = is_guard_expr(e);
        let is_clone = is_strong_clone_expr(e);
        let is_opt_diverge = init.diverge.is_some();
        let safe_target = if is_opt_diverge {
            extract_opt_ident(&local.pat).and_then(|idx| {
                safe_utf8_index_target(
                    self.rel_path,
                    &init.expr,
                    self.char_boundary_fns,
                    &self.sets.safe_utf8_indices,
                    &|p| self.is_tracked_str_target(p),
                )
                .map(|t| (t, idx))
            })
        } else {
            peel_pat_ident(&local.pat).and_then(|idx| {
                safe_utf8_index_target(
                    self.rel_path,
                    &init.expr,
                    self.char_boundary_fns,
                    &self.sets.safe_utf8_indices,
                    &|p| self.is_tracked_str_target(p),
                )
                .map(|t| (t, idx))
            })
        };
        if let Some((target, idx_name)) = safe_target {
            self.sets
                .safe_utf8_indices
                .entry(target)
                .or_default()
                .insert(idx_name);
        }
        for (name, is_typed_str) in top_ids {
            if is_typed_str || rhs_is_str {
                self.sets.string_vars.insert(name.clone());
            } else {
                self.sets.string_vars.remove(&name);
            }
            if is_guard {
                self.sets.active_guards.insert(name.clone());
            }
            if is_clone {
                self.sets.strong_clones.insert(name);
            }
        }
    }
}

fn is_str_ctor_or_format(e: &Expr) -> bool {
    match e {
        Expr::Macro(m) => m
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "format"),
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "as_str" | "trim" | "trim_start" | "trim_end" | "to_string"
        ),
        Expr::Call(c) => matches!(
            &*c.func,
            Expr::Path(ep) if ep.path.segments.first().is_some_and(|s| s.ident == "String")
        ),
        _ => false,
    }
}

fn is_guard_expr(e: &Expr) -> bool {
    let inner = match e {
        Expr::Try(t) => unwrap_expr(&t.expr),
        other => other,
    };
    matches!(
        inner,
        Expr::MethodCall(mc)
            if GUARD_METHODS.contains(&mc.method.to_string().as_str()) && mc.args.is_empty()
    )
}

fn is_strong_clone_expr(e: &Expr) -> bool {
    let is_self_clone = matches!(
        e,
        Expr::MethodCall(mc)
            if mc.method == "clone"
                && mc.args.is_empty()
                && matches!(unwrap_expr(&mc.receiver), Expr::Path(p) if p.path.is_ident("self"))
    );
    is_self_clone
        || matches!(
            e,
            Expr::Call(c) if matches!(&*c.func, Expr::Path(ep) if path_is(&ep.path, &[&["Rc", "clone"], &["Arc", "clone"], &["std", "rc", "Rc", "clone"], &["std", "sync", "Arc", "clone"]]))
        )
}

impl<'ast> Visit<'ast> for FnRmVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        let saved = enter_rm_inner(&mut self.sets);
        for stmt in &block.stmts {
            let prev_mut = std::mem::take(&mut self.sets.reassigned_outer);
            self.visit_stmt(stmt);
            let stmt_mut = std::mem::take(&mut self.sets.reassigned_outer);
            if let Stmt::Expr(Expr::If(e), _) = stmt
                && e.else_branch.is_none()
                && block_always_diverges(&e.then_branch)
            {
                let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
                collect_utf8_guards(&e.cond, &mut pos, &mut neg);
                self.sets.utf8_guarded_vars.extend(neg);
                for name in &stmt_mut {
                    invalidate_utf8(&mut self.sets, name);
                }
            }
            self.sets.reassigned_outer = prev_mut;
            self.sets.reassigned_outer.extend(stmt_mut);
        }
        let inner_mut = std::mem::take(&mut self.sets.reassigned_outer);
        self.sets = saved;
        replay_rm_reassigned(&mut self.sets, inner_mut);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let (mut pos_guards, mut neg_guards) = (BTreeSet::new(), BTreeSet::new());
        collect_utf8_guards(&node.cond, &mut pos_guards, &mut neg_guards);
        let pre_mut = std::mem::take(&mut self.sets.reassigned_outer);
        self.visit_expr(&node.cond);
        let cond_mut = std::mem::take(&mut self.sets.reassigned_outer);
        let saved = enter_rm_inner(&mut self.sets);
        self.sets.utf8_guarded_vars.extend(pos_guards);
        shadow_rm_let_ids(&mut self.sets, &node.cond);
        self.record_safe_utf8_cond(&node.cond);
        for n in &cond_mut {
            invalidate_utf8(&mut self.sets, n);
        }
        self.visit_block(&node.then_branch);
        let mut branch_muts = std::mem::take(&mut self.sets.reassigned_outer);
        self.sets = saved;
        if let Some((_, el)) = &node.else_branch {
            let saved_else = enter_rm_inner(&mut self.sets);
            self.sets.utf8_guarded_vars.extend(neg_guards);
            for n in &cond_mut {
                invalidate_utf8(&mut self.sets, n);
            }
            self.visit_expr(el);
            branch_muts.extend(std::mem::take(&mut self.sets.reassigned_outer));
            self.sets = saved_else;
        }
        self.sets.reassigned_outer = pre_mut;
        branch_muts.extend(cond_mut);
        replay_rm_reassigned(&mut self.sets, branch_muts);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let mut arm_muts = BTreeSet::new();
        for arm in &node.arms {
            let saved = enter_rm_inner(&mut self.sets);
            shadow_rm_pat(&mut self.sets, &arm.pat, false);
            if let Some((_, g)) = &arm.guard {
                self.visit_expr(g);
            }
            self.visit_expr(&arm.body);
            arm_muts.extend(std::mem::take(&mut self.sets.reassigned_outer));
            self.sets = saved;
        }
        replay_rm_reassigned(&mut self.sets, arm_muts);
    }
    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.visit_expr(&node.cond);
        let saved = enter_rm_inner(&mut self.sets);
        shadow_rm_let_ids(&mut self.sets, &node.cond);
        self.visit_block(&node.body);
        let inner_mut = std::mem::take(&mut self.sets.reassigned_outer);
        self.sets = saved;
        replay_rm_reassigned(&mut self.sets, inner_mut);
    }
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let saved = enter_rm_inner(&mut self.sets);
        shadow_rm_pat(&mut self.sets, &node.pat, false);
        if let Some(target) = safe_utf8_iter_target(&node.expr)
            && self.is_tracked_str_target(&target)
            && let Some(idx_name) = extract_first_tuple_ident(&node.pat)
        {
            self.sets
                .safe_utf8_indices
                .entry(target)
                .or_default()
                .insert(idx_name);
        }
        self.visit_block(&node.body);
        let inner_mut = std::mem::take(&mut self.sets.reassigned_outer);
        self.sets = saved;
        replay_rm_reassigned(&mut self.sets, inner_mut);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.visit_expr(&node.right);
        self.visit_expr(&node.left);
        record_rm_assign(&mut self.sets, &node.left);
    }
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(l) = stmt {
            if let Some(init) = &l.init {
                self.visit_expr(&init.expr);
                if let Some((_, div)) = &init.diverge {
                    self.visit_expr(div);
                }
            }
            self.track_local(l);
        } else {
            visit::visit_stmt(self, stmt);
        }
    }
    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        self.check_utf8_index(node);
        visit::visit_expr_index(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_op(&node.op) {
            self.visit_expr(&node.right);
            self.visit_expr(&node.left);
            record_rm_assign(&mut self.sets, &node.left);
            return;
        }
        if matches!(node.op, BinOp::Or(_) | BinOp::And(_))
            && AstScan::has_method(None, Some(&node.left), &SHORTCIRCUIT_MUTS)
            && AstScan::has_method(None, Some(&node.right), &SHORTCIRCUIT_MUTS)
        {
            let op = if matches!(node.op, BinOp::Or(_)) {
                "||"
            } else {
                "&&"
            };
            self.emit("SIG-SHORTCIRCUIT-EFFECT-001", node.span().start().line, op, format!("short-circuit `{op}` skips RHS state mutation when LHS triggers; evaluate both into locals first"));
        }
        if matches!(node.op, BinOp::And(_) | BinOp::Or(_)) {
            let pre_mut = std::mem::take(&mut self.sets.reassigned_outer);
            self.visit_expr(&node.left);
            let lhs_mut = std::mem::take(&mut self.sets.reassigned_outer);
            let saved = enter_rm_inner(&mut self.sets);
            let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
            collect_utf8_guards(&node.left, &mut pos, &mut neg);
            let is_and = matches!(node.op, BinOp::And(_));
            self.sets
                .utf8_guarded_vars
                .extend(if is_and { pos } else { neg });
            if is_and {
                shadow_rm_let_ids(&mut self.sets, &node.left);
                self.record_safe_utf8_cond(&node.left);
            }
            for n in &lhs_mut {
                invalidate_utf8(&mut self.sets, n);
            }
            self.visit_expr(&node.right);
            let mut both_mut = std::mem::take(&mut self.sets.reassigned_outer);
            self.sets = saved;
            self.sets.reassigned_outer = pre_mut;
            both_mut.extend(lhs_mut);
            replay_rm_reassigned(&mut self.sets, both_mut);
            return;
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let line = node.span().start().line;
        if let Expr::Path(ep) = &*node.func {
            let leaks: &[&[&str]] = &[&["Box", "leak"], &["std", "boxed", "Box", "leak"]];
            let drops: &[&[&str]] = &[&["drop"], &["std", "mem", "drop"], &["core", "mem", "drop"]];
            if path_is(&ep.path, leaks) {
                self.emit(
                    "SIG-GLOBAL-MUT-001",
                    line,
                    "Box::leak",
                    "production `Box::leak` leaks",
                );
            }
            if path_is(&ep.path, drops)
                && let Some(Expr::Path(ap)) = node.args.first().map(unwrap_expr)
                && let Some(id) = ap.path.get_ident()
            {
                let id_s = id.to_string();
                if !self.sets.shadowed_guards.contains(&id_s) {
                    self.sets.active_guards.remove(&id_s);
                }
            } else if !self.sets.active_guards.is_empty()
                && let Some(id) = ep.path.get_ident()
                && self.sets.closure_params.contains(&id.to_string())
            {
                let msg = format!("closure `{id}` called while borrow/lock guard is held");
                self.emit("SIG-BORROW-REENTRY-001", line, id.to_string(), msg);
            }
            if let Some(last) = ep.path.segments.last().map(|s| s.ident.to_string())
                && (last.starts_with("register_")
                    || last.ends_with("_handler")
                    || (LISTENER_FUNCS.contains(&last.as_str())
                        && ep.path.segments.iter().any(|s| {
                            matches!(
                                s.ident.to_string().as_str(),
                                "Effect" | "Closure" | "TrayIconEvent" | "MenuEvent"
                            )
                        })))
            {
                self.check_rc_closure_args(&node.args, &last);
            }
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if !self.sets.active_guards.is_empty()
            && REENTRY_METHODS.contains(&m.as_str())
            && node.args.is_empty()
        {
            self.emit(
                "SIG-BORROW-REENTRY-001",
                node.method.span().start().line,
                m.clone(),
                format!("`.{m}()` called while borrow/lock guard is still held; drop guard first"),
            );
        }
        if m.starts_with("add_event_listener") || m.starts_with("register_") {
            self.check_rc_closure_args(&node.args, &m);
        }
        visit::visit_expr_method_call(self, node);
        if STRING_MUT_METHODS.contains(&m.as_str())
            && let Some(target) = expr_dotted_path(&node.receiver)
        {
            record_rm_mut_target(&mut self.sets, &target);
        }
    }
    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let saved_g = std::mem::take(&mut self.sets.active_guards);
        let saved_u = std::mem::take(&mut self.sets.utf8_guarded_vars);
        let saved_si = std::mem::take(&mut self.sets.safe_utf8_indices);
        let saved_m = std::mem::take(&mut self.sets.reassigned_outer);
        visit::visit_expr_closure(self, node);
        self.sets.active_guards = saved_g;
        self.sets.utf8_guarded_vars = saved_u;
        self.sets.safe_utf8_indices = saved_si;
        self.sets.reassigned_outer = saved_m;
    }
}

fn peel_pat_ident(pat: &Pat) -> Option<String> {
    match peel_pat_ref_type(pat) {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        _ => None,
    }
}

fn extract_opt_ident(pat: &Pat) -> Option<String> {
    let Pat::TupleStruct(ts) = peel_pat_ref_type(pat) else {
        return None;
    };
    if ts
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "Some" || s.ident == "Ok")
        && let Some(first) = ts.elems.first()
    {
        return peel_pat_ident(first);
    }
    None
}

fn extract_first_tuple_ident(pat: &Pat) -> Option<String> {
    let Pat::Tuple(pt) = peel_pat_ref_type(pat) else {
        return None;
    };
    pt.elems.first().and_then(peel_pat_ident)
}
