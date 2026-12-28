use std::collections::{BTreeMap, BTreeSet};

use syn::{Expr, Pat};

use super::super::rm_signals::{
    collect_assign_lhs_paths, collect_cond_let_idents, collect_pat_idents, pair_rest_index,
    peel_pat_ref_type,
};
use super::predicates::{
    ClampBound, collect_finite_guards, collect_is_none_guards, collect_order_guards,
    expr_root_name, is_nan_expr, strip_wrappers,
};

const DROP_MUT_METHODS: [&str; 4] = ["clear", "remove", "swap_remove", "drain"];
const OPTION_MUT_METHODS: [&str; 5] = [
    "replace",
    "insert",
    "get_or_insert",
    "get_or_insert_with",
    "get_or_insert_default",
];

#[derive(Default, Clone)]
pub(super) struct SurvScopes {
    pub(super) finite_guarded_vars: BTreeSet<String>,
    pub(super) none_guarded_vars: BTreeSet<String>,
    pub(super) ordered_clamp_locals: BTreeMap<String, ClampBound>,
    pub(super) ordered_pairs: BTreeSet<(String, String)>,
    pub(super) int_locals: BTreeSet<String>,
    pub(super) nan_locals: BTreeSet<String>,
    pub(super) bound_locals: BTreeSet<String>,
    pub(super) active_mut_guards: BTreeSet<String>,
    pub(super) shadowed_guards: BTreeSet<String>,
    pub(super) guard_sources: BTreeMap<String, BTreeSet<String>>,
    shadowed_names: BTreeSet<String>,
    pub(super) reassigned_outer: BTreeMap<String, bool>,
}

pub(super) fn invalidate_surv_guards_only(scopes: &mut SurvScopes, name: &str) {
    if name.is_empty() {
        return;
    }
    let pfx = format!("{name}.");
    let matches = |k: &str| k == name || k.starts_with(&pfx);
    scopes.finite_guarded_vars.retain(|k| !matches(k));
    scopes.none_guarded_vars.retain(|k| !matches(k));
    scopes.ordered_clamp_locals.retain(|k, b| match b {
        ClampBound::GePeer(p) | ClampBound::LePeer(p) => !matches(k) && !matches(p.as_str()),
        ClampBound::GeLit(_) | ClampBound::LeLit(_) => !matches(k),
    });
    scopes
        .ordered_pairs
        .retain(|(lo, hi)| !matches(lo) && !matches(hi));
}

fn invalidate_surv_binding(scopes: &mut SurvScopes, name: &str) {
    if name.is_empty() {
        return;
    }
    invalidate_surv_guards_only(scopes, name);
    let pfx = format!("{name}.");
    scopes
        .nan_locals
        .retain(|k| k != name && !k.starts_with(&pfx));
}

fn paths_match(p1: &syn::Path, p2: &syn::Path) -> bool {
    p1.leading_colon.is_some() == p2.leading_colon.is_some()
        && p1.segments.len() == p2.segments.len()
        && p1
            .segments
            .iter()
            .zip(p2.segments.iter())
            .all(|(a, b)| a.ident == b.ident)
}

fn is_pat_rest(pat: &Pat) -> bool {
    match peel_pat_ref_type(pat) {
        Pat::Rest(_) => true,
        Pat::Ident(pi) => pi.subpat.as_ref().is_some_and(|(_, sub)| is_pat_rest(sub)),
        _ => false,
    }
}

fn is_expr_rest(expr: &Expr) -> bool {
    matches!(strip_wrappers(expr), Expr::Range(r) if r.start.is_none() && r.end.is_none())
}

pub(super) fn record_assign_invalidation(scopes: &mut SurvScopes, lhs: &Expr, rhs: &Expr) {
    let pre_nan = scopes.nan_locals.clone();
    record_assign_pair(scopes, lhs, Some(rhs), &pre_nan);
}

fn pair_assign_seq(
    scopes: &mut SurvScopes,
    lhs_elems: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    rhs_elems: Option<&syn::punctuated::Punctuated<Expr, syn::Token![,]>>,
    pre_nan: &BTreeSet<String>,
) {
    let rp = lhs_elems.iter().position(is_expr_rest);
    for (i, le) in lhs_elems.iter().enumerate() {
        let re = rhs_elems.and_then(|r| r.get(pair_rest_index(i, lhs_elems.len(), r.len(), rp)?));
        record_assign_pair(scopes, le, re, pre_nan);
    }
}

fn record_assign_pair(
    scopes: &mut SurvScopes,
    lhs: &Expr,
    rhs: Option<&Expr>,
    pre_nan: &BTreeSet<String>,
) {
    let rhs_u = rhs.map(strip_wrappers);
    match strip_wrappers(lhs) {
        Expr::Tuple(lt) => {
            let rt = rhs_u.and_then(|e| match e {
                Expr::Tuple(t) => Some(&t.elems),
                _ => None,
            });
            pair_assign_seq(scopes, &lt.elems, rt, pre_nan);
        }
        Expr::Array(la) => {
            let ra = rhs_u.and_then(|e| match e {
                Expr::Array(a) => Some(&a.elems),
                _ => None,
            });
            pair_assign_seq(scopes, &la.elems, ra, pre_nan);
        }
        Expr::Struct(ls) => {
            let rs = rhs_u.and_then(|e| match e {
                Expr::Struct(s) => Some(s),
                _ => None,
            });
            for lf in &ls.fields {
                let rf = rs.and_then(|s| s.fields.iter().find(|f| f.member == lf.member));
                record_assign_pair(scopes, &lf.expr, rf.map(|f| &f.expr), pre_nan);
            }
        }
        Expr::Call(lc) => {
            let rc = rhs_u.and_then(|e| match e {
                Expr::Call(c) => match (strip_wrappers(&lc.func), strip_wrappers(&c.func)) {
                    (Expr::Path(lp), Expr::Path(rp))
                        if lp.qself.is_none()
                            && rp.qself.is_none()
                            && paths_match(&lp.path, &rp.path) =>
                    {
                        Some(&c.args)
                    }
                    _ => None,
                },
                _ => None,
            });
            pair_assign_seq(scopes, &lc.args, rc, pre_nan);
        }
        other => {
            let mut names = Vec::new();
            collect_assign_lhs_paths(other, &mut names);
            let mark_nan = names.len() == 1 && rhs_u.is_some_and(|r| is_nan_expr(r, pre_nan));
            for name in names {
                let root = name.split('.').next().unwrap_or(&name);
                let shadowed = scopes.shadowed_names.contains(root);
                invalidate_surv_binding(scopes, &name);
                if mark_nan {
                    scopes.nan_locals.insert(name.clone());
                }
                if !shadowed {
                    *scopes.reassigned_outer.entry(name).or_insert(false) |= mark_nan;
                }
            }
        }
    }
}

pub(super) fn collect_pat_nan_locals(
    pat: &Pat,
    expr: &Expr,
    nan_locals: &BTreeSet<String>,
    out: &mut Vec<String>,
) {
    let p = peel_pat_ref_type(pat);
    let e = strip_wrappers(expr);
    match (p, e) {
        (Pat::Ident(pi), _) => {
            if is_nan_expr(e, nan_locals) {
                out.push(pi.ident.to_string());
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_nan_locals(sub, e, nan_locals, out);
            }
        }
        (Pat::Tuple(pt), Expr::Tuple(et)) => {
            let rp = pt.elems.iter().position(is_pat_rest);
            for (i, pe) in pt.elems.iter().enumerate() {
                if let Some(ri) = pair_rest_index(i, pt.elems.len(), et.elems.len(), rp)
                    && let Some(ee) = et.elems.get(ri)
                {
                    collect_pat_nan_locals(pe, ee, nan_locals, out);
                }
            }
        }
        (Pat::TupleStruct(pt), Expr::Call(ec)) if matches!(strip_wrappers(&ec.func), Expr::Path(ep) if ep.qself.is_none() && paths_match(&pt.path, &ep.path)) =>
        {
            let rp = pt.elems.iter().position(is_pat_rest);
            for (i, pe) in pt.elems.iter().enumerate() {
                if let Some(ri) = pair_rest_index(i, pt.elems.len(), ec.args.len(), rp)
                    && let Some(ee) = ec.args.get(ri)
                {
                    collect_pat_nan_locals(pe, ee, nan_locals, out);
                }
            }
        }
        (Pat::Slice(ps), Expr::Array(ea)) => {
            let rp = ps.elems.iter().position(is_pat_rest);
            for (i, pe) in ps.elems.iter().enumerate() {
                if let Some(ri) = pair_rest_index(i, ps.elems.len(), ea.elems.len(), rp)
                    && let Some(ee) = ea.elems.get(ri)
                {
                    collect_pat_nan_locals(pe, ee, nan_locals, out);
                }
            }
        }
        (Pat::Struct(ps), Expr::Struct(es)) => {
            for pf in &ps.fields {
                if let Some(ef) = es.fields.iter().find(|f| f.member == pf.member) {
                    collect_pat_nan_locals(&pf.pat, &ef.expr, nan_locals, out);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn apply_cond_muts(scopes: &mut SurvScopes, muts: &BTreeMap<String, bool>) {
    for (name, &is_nan) in muts {
        invalidate_surv_guards_only(scopes, name);
        if is_nan {
            scopes.nan_locals.insert(name.clone());
        }
    }
}

pub(super) fn merge_reassigned(dst: &mut BTreeMap<String, bool>, src: BTreeMap<String, bool>) {
    for (k, is_nan) in src {
        *dst.entry(k).or_insert(false) |= is_nan;
    }
}

pub(super) fn replay_reassigned(scopes: &mut SurvScopes, inner_mut: BTreeMap<String, bool>) {
    for (name, is_nan) in inner_mut {
        invalidate_surv_guards_only(scopes, &name);
        if is_nan {
            scopes.nan_locals.insert(name.clone());
        }
        let root = name.split('.').next().unwrap_or(&name);
        if !scopes.shadowed_names.contains(root) {
            *scopes.reassigned_outer.entry(name).or_insert(false) |= is_nan;
        }
    }
}

pub(super) fn shadow_pat_idents(scopes: &mut SurvScopes, pat: &Pat) {
    let mut ids = Vec::new();
    collect_pat_idents(pat, &mut ids);
    for id in ids {
        invalidate_surv_binding(scopes, &id);
        scopes.int_locals.remove(&id);
        if scopes.active_mut_guards.contains(&id) {
            scopes.shadowed_guards.insert(id.clone());
        }
        scopes.bound_locals.insert(id.clone());
        scopes.shadowed_names.insert(id);
    }
}

pub(super) fn shadow_let_ids(scopes: &mut SurvScopes, expr: &Expr) {
    let mut ids = Vec::new();
    collect_cond_let_idents(expr, &mut ids);
    for id in ids {
        invalidate_surv_binding(scopes, &id);
        scopes.int_locals.remove(&id);
        if scopes.active_mut_guards.contains(&id) {
            scopes.shadowed_guards.insert(id.clone());
        }
        scopes.bound_locals.insert(id.clone());
        scopes.shadowed_names.insert(id);
    }
}

pub(super) fn enter_inner_scope(scopes: &mut SurvScopes) -> SurvScopes {
    let saved = scopes.clone();
    scopes.shadowed_names.clear();
    scopes.reassigned_outer.clear();
    saved
}

pub(super) struct CondGuards {
    pub(super) finite_pos: BTreeSet<String>,
    pub(super) finite_neg: BTreeSet<String>,
    pub(super) none_pos: BTreeSet<String>,
    pub(super) none_neg: BTreeSet<String>,
    pub(super) order_pos: BTreeSet<(String, String)>,
    pub(super) order_neg: BTreeSet<(String, String)>,
}

pub(super) fn collect_cond_guards(cond: &Expr) -> CondGuards {
    let (mut finite_pos, mut finite_neg, mut none_pos, mut none_neg) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let (mut order_pos, mut order_neg) = (BTreeSet::new(), BTreeSet::new());
    collect_finite_guards(cond, &mut finite_pos, &mut finite_neg);
    collect_is_none_guards(cond, &mut none_pos, &mut none_neg);
    collect_order_guards(cond, &mut order_pos, &mut order_neg);
    CondGuards {
        finite_pos,
        finite_neg,
        none_pos,
        none_neg,
        order_pos,
        order_neg,
    }
}

pub(super) fn extend_guards(
    scopes: &mut SurvScopes,
    finite: BTreeSet<String>,
    none: BTreeSet<String>,
    order: BTreeSet<(String, String)>,
) {
    scopes.finite_guarded_vars.extend(finite);
    scopes.none_guarded_vars.extend(none);
    scopes.ordered_pairs.extend(order);
}

fn invalidate_none_guard(scopes: &mut SurvScopes, name: &str) {
    if name.is_empty() {
        return;
    }
    let pfx = format!("{name}.");
    scopes
        .none_guarded_vars
        .retain(|k| k != name && !k.starts_with(&pfx));
    let root = name.split('.').next().unwrap_or(name);
    if !scopes.shadowed_names.contains(root) {
        scopes
            .reassigned_outer
            .entry(name.to_owned())
            .or_insert(false);
    }
}

fn peel_deref_root_name(mut expr: &Expr) -> String {
    while let Expr::Unary(u) = strip_wrappers(expr)
        && matches!(u.op, syn::UnOp::Deref(_))
    {
        expr = &u.expr;
    }
    expr_root_name(expr)
}

pub(super) fn invalidate_none_for_method(scopes: &mut SurvScopes, method: &str, receiver: &Expr) {
    if OPTION_MUT_METHODS.contains(&method) {
        let root = peel_deref_root_name(receiver);
        invalidate_none_guard(scopes, &root);
    }
}

pub(super) fn invalidate_none_for_call_args(
    scopes: &mut SurvScopes,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) {
    for arg in args {
        if let Expr::Reference(r) = arg
            && r.mutability.is_some()
        {
            let root = peel_deref_root_name(&r.expr);
            invalidate_none_guard(scopes, &root);
        }
    }
}

pub(super) fn is_unguarded_deref_target(scopes: &SurvScopes, target: &str) -> bool {
    scopes.active_mut_guards.contains(target) && !scopes.none_guarded_vars.contains(target)
}

pub(super) fn is_guard_drop_method(scopes: &SurvScopes, recv_root: &str, method: &str) -> bool {
    DROP_MUT_METHODS.contains(&method)
        && (scopes.active_mut_guards.contains(recv_root)
            || scopes
                .guard_sources
                .values()
                .any(|sources| sources.contains(recv_root)))
}
