use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Lit, Macro, Pat};

use crate::graph::rules::is_test_fn_attr;

use super::super::match_cqs_signals::push_sig;
use super::super::signals::SignalFinding;

const FLOAT_GUARD_NAMES: [&str; 16] = [
    "det", "depth", "span", "damping", "scale", "denom", "ratio", "step", "area", "dist", "width",
    "height", "iw", "ih", "radius", "zoom",
];
const GUARD_METHODS: [&str; 4] = ["borrow_mut", "try_borrow_mut", "write", "lock"];

pub(super) fn inspect_test_items_for_vacuous_asserts(
    rel_path: &str,
    items: &[Item],
    findings: &mut Vec<SignalFinding>,
) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    inspect_test_items_for_vacuous_asserts(rel_path, inner, findings);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let mut scan = TestAssertScan {
                    total: 0,
                    inside_unhandled_if_let: 0,
                    depth_unhandled: 0,
                };
                scan.visit_block(&f.block);
                if scan.total > 0 && scan.total == scan.inside_unhandled_if_let {
                    push_sig(
                        findings,
                        "TEST-VACUOUS-ASSERT-002",
                        rel_path,
                        f.sig.ident.span().start().line,
                        f.sig.ident.to_string(),
                        format!(
                            "test `{}` places all assertions inside `if let` without an `else` failure branch (passes vacuously on `None`/`Err`)",
                            f.sig.ident
                        ),
                    );
                }
            }
            _ => {}
        }
    }
}

struct TestAssertScan {
    total: usize,
    inside_unhandled_if_let: usize,
    depth_unhandled: usize,
}

impl<'ast> Visit<'ast> for TestAssertScan {
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let is_unhandled_if_let = matches!(&*node.cond, Expr::Let(_)) && node.else_branch.is_none();
        if is_unhandled_if_let {
            self.depth_unhandled += 1;
        }
        self.visit_block(&node.then_branch);
        if is_unhandled_if_let {
            self.depth_unhandled = self.depth_unhandled.saturating_sub(1);
        }
        if let Some((_, el)) = &node.else_branch {
            self.visit_expr(el);
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac.path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "assert" | "assert_eq" | "assert_ne"
            )
        }) {
            self.total += 1;
            if self.depth_unhandled > 0 {
                self.inside_unhandled_if_let += 1;
            }
        }
        visit::visit_macro(self, mac);
    }
}

pub(super) fn strip_wrappers(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}

pub(super) fn local_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => local_ident(&pt.pat),
        _ => None,
    }
}

pub(super) fn expr_root_name(expr: &Expr) -> String {
    match strip_wrappers(expr) {
        Expr::Path(ep) => ep
            .path
            .get_ident()
            .map_or_else(String::new, ToString::to_string),
        Expr::Field(ef) => {
            let base = expr_root_name(&ef.base);
            if base.is_empty() {
                return String::new();
            }
            let member = match &ef.member {
                syn::Member::Named(m) => m.to_string(),
                syn::Member::Unnamed(i) => i.index.to_string(),
            };
            format!("{base}.{member}")
        }
        _ => String::new(),
    }
}

pub(super) fn expr_is_mut_guard(expr: &Expr) -> bool {
    let e = match strip_wrappers(expr) {
        Expr::Try(t) => strip_wrappers(&t.expr),
        other => other,
    };
    matches!(e, Expr::MethodCall(mc) if GUARD_METHODS.contains(&mc.method.to_string().as_str()))
}

pub(super) fn pat_is_err_or_none(pat: &Pat) -> bool {
    match pat {
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::TupleStruct(ts) => ts.path.segments.last().is_some_and(|s| s.ident == "Err"),
        Pat::Or(po) => po.cases.iter().any(pat_is_err_or_none),
        _ => false,
    }
}

pub(super) fn is_float_literal(expr: &Expr) -> bool {
    match strip_wrappers(expr) {
        Expr::Lit(l) => matches!(l.lit, Lit::Float(_)),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => is_float_literal(&u.expr),
        _ => false,
    }
}

fn parse_numeric_literal(expr: &Expr) -> Option<f64> {
    match strip_wrappers(expr) {
        Expr::Lit(l) => match &l.lit {
            Lit::Float(f) => f.base10_parse::<f64>().ok(),
            Lit::Int(i) => i.base10_parse::<f64>().ok(),
            _ => None,
        },
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
            parse_numeric_literal(&u.expr).map(|v| -v)
        }
        _ => None,
    }
}

pub(super) fn float_guard_var_name(expr: &Expr) -> Option<String> {
    let full = match strip_wrappers(expr) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string)?,
        Expr::MethodCall(mc) if mc.method == "abs" && mc.args.is_empty() => {
            expr_root_name(&mc.receiver)
        }
        Expr::Field(_) => expr_root_name(expr),
        _ => return None,
    };
    if full.is_empty() {
        return None;
    }
    let leaf = full.rsplit('.').next().unwrap_or(&full);
    let lower = leaf.to_ascii_lowercase();
    FLOAT_GUARD_NAMES.contains(&lower.as_str()).then_some(full)
}

pub(super) fn collect_finite_guards(
    expr: &Expr,
    pos_out: &mut BTreeSet<String>,
    neg_out: &mut BTreeSet<String>,
) {
    match strip_wrappers(expr) {
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            collect_finite_guards(&u.expr, neg_out, pos_out);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            let mut dummy = BTreeSet::new();
            collect_finite_guards(&b.left, pos_out, &mut dummy);
            collect_finite_guards(&b.right, pos_out, &mut dummy);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            let mut dummy = BTreeSet::new();
            collect_finite_guards(&b.left, &mut dummy, neg_out);
            collect_finite_guards(&b.right, &mut dummy, neg_out);
        }
        Expr::MethodCall(mc) if mc.method == "is_finite" && mc.args.is_empty() => {
            let n = expr_root_name(&mc.receiver);
            if !n.is_empty() {
                pos_out.insert(n);
            }
        }
        _ => {}
    }
}

pub(super) fn cond_has_let(expr: &Expr) -> bool {
    match strip_wrappers(expr) {
        Expr::Let(_) => true,
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            cond_has_let(&b.left) || cond_has_let(&b.right)
        }
        _ => false,
    }
}

#[derive(Clone)]
pub(super) enum ClampBound {
    AtLeast(String),
    AtMost(String),
}

pub(super) fn clamp_peer_bound(expr: &Expr) -> Option<ClampBound> {
    let Expr::MethodCall(mc) = strip_wrappers(expr) else {
        return None;
    };
    if mc.args.len() != 1 {
        return None;
    }
    let arg = mc.args.first()?;
    let peer = expr_root_name(arg);
    if peer.is_empty() {
        return None;
    }
    match mc.method.to_string().as_str() {
        "max" => Some(ClampBound::AtLeast(peer)),
        "min" => Some(ClampBound::AtMost(peer)),
        _ => None,
    }
}

pub(super) fn collect_hash_struct_wildcard_lines(pat: &Pat, out: &mut Vec<usize>) {
    match pat {
        Pat::Struct(ps) => {
            if ps.rest.is_some() {
                out.push(ps.span().start().line);
            }
            ps.fields
                .iter()
                .for_each(|f| collect_hash_struct_wildcard_lines(&f.pat, out));
        }
        Pat::Paren(pp) => collect_hash_struct_wildcard_lines(&pp.pat, out),
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                collect_hash_struct_wildcard_lines(sub, out);
            }
        }
        Pat::Slice(ps) => ps
            .elems
            .iter()
            .for_each(|p| collect_hash_struct_wildcard_lines(p, out)),
        Pat::Type(pt) => collect_hash_struct_wildcard_lines(&pt.pat, out),
        Pat::Reference(pr) => collect_hash_struct_wildcard_lines(&pr.pat, out),
        Pat::Tuple(pt) => pt
            .elems
            .iter()
            .for_each(|p| collect_hash_struct_wildcard_lines(p, out)),
        Pat::TupleStruct(pt) => pt
            .elems
            .iter()
            .for_each(|p| collect_hash_struct_wildcard_lines(p, out)),
        Pat::Or(po) => po
            .cases
            .iter()
            .for_each(|p| collect_hash_struct_wildcard_lines(p, out)),
        _ => {}
    }
}

pub(super) fn is_nan_expr(expr: &Expr, nan_locals: &BTreeSet<String>) -> bool {
    match strip_wrappers(expr) {
        Expr::Path(ep) => {
            ep.path.segments.last().is_some_and(|s| s.ident == "NAN")
                || ep
                    .path
                    .get_ident()
                    .is_some_and(|id| nan_locals.contains(&id.to_string()))
        }
        Expr::Field(_) => {
            let name = expr_root_name(expr);
            !name.is_empty() && nan_locals.contains(&name)
        }
        Expr::MethodCall(mc) if matches!(mc.method.to_string().as_str(), "max" | "min") => {
            is_nan_expr(&mc.receiver, nan_locals)
                || mc.args.iter().any(|a| is_nan_expr(a, nan_locals))
        }
        _ => false,
    }
}

pub(super) fn is_clamp_ordered(
    ordered: &BTreeMap<String, ClampBound>,
    nan_locals: &BTreeSet<String>,
    lo: &Expr,
    hi: &Expr,
) -> bool {
    if is_nan_expr(lo, nan_locals) || is_nan_expr(hi, nan_locals) {
        return false;
    }
    if let (Some(lv), Some(hv)) = (parse_numeric_literal(lo), parse_numeric_literal(hi)) {
        return lv <= hv;
    }
    let lo_name = expr_root_name(lo);
    let hi_name = expr_root_name(hi);
    let hi_ge_lo = !lo_name.is_empty()
        && matches!(ordered.get(&hi_name), Some(ClampBound::AtLeast(p)) if p == &lo_name);
    let lo_le_hi = !hi_name.is_empty()
        && matches!(ordered.get(&lo_name), Some(ClampBound::AtMost(p)) if p == &hi_name);
    hi_ge_lo || lo_le_hi || {
        let in_hi = !lo_name.is_empty()
            && matches!(clamp_peer_bound(hi), Some(ClampBound::AtLeast(ref p)) if p == &lo_name);
        let in_lo = !hi_name.is_empty()
            && matches!(clamp_peer_bound(lo), Some(ClampBound::AtMost(ref p)) if p == &hi_name);
        in_hi || in_lo
    }
}

pub(super) fn sig_takes_hasher(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| {
        let syn::FnArg::Typed(pt) = arg else {
            return false;
        };
        ty_mentions_hasher(&pt.ty)
    })
}

fn ty_mentions_hasher(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(r) => ty_mentions_hasher(&r.elem),
        syn::Type::ImplTrait(it) => it.bounds.iter().any(|b| {
            matches!(
                b,
                syn::TypeParamBound::Trait(tb)
                    if tb.path.segments.last().is_some_and(|s| s.ident == "Hasher")
            )
        }),
        syn::Type::TraitObject(to) => to.bounds.iter().any(|b| {
            matches!(
                b,
                syn::TypeParamBound::Trait(tb)
                    if tb.path.segments.last().is_some_and(|s| s.ident == "Hasher")
            )
        }),
        syn::Type::Path(tp) => tp.path.segments.last().is_some_and(|s| s.ident == "Hasher"),
        _ => false,
    }
}

pub(super) fn collect_is_none_guards(
    cond: &Expr,
    pos: &mut BTreeSet<String>,
    neg: &mut BTreeSet<String>,
) {
    match cond {
        Expr::Paren(p) => collect_is_none_guards(&p.expr, pos, neg),
        Expr::Group(g) => collect_is_none_guards(&g.expr, pos, neg),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            collect_is_none_guards(&u.expr, neg, pos);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            let mut ignore = BTreeSet::new();
            collect_is_none_guards(&b.left, pos, &mut ignore);
            collect_is_none_guards(&b.right, pos, &mut ignore);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            let mut ignore = BTreeSet::new();
            collect_is_none_guards(&b.left, &mut ignore, neg);
            collect_is_none_guards(&b.right, &mut ignore, neg);
        }
        Expr::MethodCall(mc) if mc.args.is_empty() => {
            let root = expr_root_name(&mc.receiver);
            if root.is_empty() {
                return;
            }
            if mc.method == "is_none" {
                pos.insert(root);
            } else if mc.method == "is_some" {
                neg.insert(root);
            }
        }
        _ => {}
    }
}

pub(super) fn find_mem_take_scratch(node: &syn::ExprCall) -> Option<String> {
    let Expr::Path(ep) = &*node.func else {
        return None;
    };
    let is_take = ep.path.segments.last().is_some_and(|s| s.ident == "take")
        && (ep.path.segments.len() == 1 || ep.path.segments.iter().any(|s| s.ident == "mem"));
    let Expr::Reference(rf) = is_take.then(|| node.args.first()).flatten()? else {
        return None;
    };
    if let Expr::Field(ef) = strip_wrappers(&rf.expr)
        && let syn::Member::Named(field) = &ef.member
    {
        let target = format!("{}.{}", expr_root_name(&ef.base), field).to_ascii_lowercase();
        if target.contains("scratch") || target.contains("pool") || target.contains("reuse") {
            return Some(target);
        }
    }
    None
}
