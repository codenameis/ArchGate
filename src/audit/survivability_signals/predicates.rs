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

const INT_TYPES: [&str; 12] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];
const INT_ZERO_ARG_METHODS: [&str; 3] = ["len", "count", "capacity"];

pub(super) fn collect_sig_int_params(sig: &syn::Signature, out: &mut BTreeSet<String>) {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && is_int_type(&pt.ty)
            && let Some(id) = local_ident(&pt.pat)
        {
            out.insert(id);
        }
    }
}

pub(super) fn pat_has_int_type(pat: &Pat) -> bool {
    match pat {
        Pat::Type(pt) => is_int_type(&pt.ty),
        Pat::Paren(pp) => pat_has_int_type(&pp.pat),
        Pat::Reference(pr) => pat_has_int_type(&pr.pat),
        _ => false,
    }
}

fn is_int_type(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(r) => is_int_type(&r.elem),
        syn::Type::Paren(p) => is_int_type(&p.elem),
        syn::Type::Group(g) => is_int_type(&g.elem),
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|s| INT_TYPES.contains(&s.ident.to_string().as_str())),
        _ => false,
    }
}

pub(super) fn is_int_expr(expr: &Expr, int_locals: &BTreeSet<String>) -> bool {
    match strip_wrappers(expr) {
        Expr::Lit(l) => matches!(l.lit, Lit::Int(_)),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => is_int_expr(&u.expr, int_locals),
        Expr::Cast(c) => is_int_type(&c.ty),
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                return int_locals.contains(&id.to_string());
            }
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            matches!(
                segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
                [t, "MIN" | "MAX" | "BITS"] if INT_TYPES.contains(t)
            )
        }
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            (INT_ZERO_ARG_METHODS.contains(&m.as_str()) && mc.args.is_empty())
                || ((m.starts_with("saturating_")
                    || m.starts_with("wrapping_")
                    || m.starts_with("checked_"))
                    && is_int_expr(&mc.receiver, int_locals))
        }
        Expr::Binary(b)
            if matches!(
                b.op,
                syn::BinOp::Add(_)
                    | syn::BinOp::Sub(_)
                    | syn::BinOp::Mul(_)
                    | syn::BinOp::Div(_)
                    | syn::BinOp::Rem(_)
                    | syn::BinOp::BitAnd(_)
                    | syn::BinOp::BitOr(_)
                    | syn::BinOp::BitXor(_)
                    | syn::BinOp::Shl(_)
                    | syn::BinOp::Shr(_)
            ) =>
        {
            is_int_expr(&b.left, int_locals) && is_int_expr(&b.right, int_locals)
        }
        _ => false,
    }
}

pub(super) fn eval_const_numeric(
    expr: &Expr,
    consts: &BTreeMap<String, f64>,
    bound_locals: Option<&BTreeSet<String>>,
    depth: usize,
) -> Option<f64> {
    if depth > 8 {
        return None;
    }
    let val = match strip_wrappers(expr) {
        Expr::Lit(l) => match &l.lit {
            Lit::Float(f) => f.base10_parse::<f64>().ok()?,
            Lit::Int(i) => i.base10_parse::<f64>().ok()?,
            _ => return None,
        },
        Expr::Cast(c)
            if matches!(
                &*c.ty,
                syn::Type::Path(tp) if tp.path.is_ident("f32") || tp.path.is_ident("f64")
            ) =>
        {
            let v = eval_const_numeric(&c.expr, consts, bound_locals, depth + 1)?;
            if matches!(&*c.ty, syn::Type::Path(tp) if tp.path.is_ident("f32"))
                && v.abs() > f64::from(f32::MAX)
            {
                return None;
            }
            v
        }
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                let name = id.to_string();
                if bound_locals.is_some_and(|bl| bl.contains(&name)) {
                    return None;
                }
                *consts.get(&name)?
            } else if ep.path.segments.len() == 2
                && let (Some(owner), Some(name)) =
                    (ep.path.segments.first(), ep.path.segments.get(1))
            {
                let key = format!("{}::{}", owner.ident, name.ident);
                if let Some(&v) = consts.get(&key) {
                    v
                } else {
                    match key.as_str() {
                        "u8::MAX" => f64::from(u8::MAX),
                        "u8::MIN" => f64::from(u8::MIN),
                        "u16::MAX" => f64::from(u16::MAX),
                        "u16::MIN" => f64::from(u16::MIN),
                        "i8::MAX" => f64::from(i8::MAX),
                        "i8::MIN" => f64::from(i8::MIN),
                        "i16::MAX" => f64::from(i16::MAX),
                        "i16::MIN" => f64::from(i16::MIN),
                        _ => return None,
                    }
                }
            } else {
                return None;
            }
        }
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
            -eval_const_numeric(&u.expr, consts, bound_locals, depth + 1)?
        }
        Expr::Binary(b) => {
            let lhs = eval_const_numeric(&b.left, consts, bound_locals, depth + 1)?;
            let rhs = eval_const_numeric(&b.right, consts, bound_locals, depth + 1)?;
            match b.op {
                syn::BinOp::Add(_) => lhs + rhs,
                syn::BinOp::Sub(_) => lhs - rhs,
                syn::BinOp::Mul(_) => lhs * rhs,
                syn::BinOp::Div(_) if rhs != 0.0 => lhs / rhs,
                _ => return None,
            }
        }
        _ => return None,
    };
    val.is_finite().then_some(val)
}

pub(super) fn collect_order_guards(
    expr: &Expr,
    pos_out: &mut BTreeSet<(String, String)>,
    neg_out: &mut BTreeSet<(String, String)>,
) {
    match strip_wrappers(expr) {
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            collect_order_guards(&u.expr, neg_out, pos_out);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            let mut dummy = BTreeSet::new();
            collect_order_guards(&b.left, pos_out, &mut dummy);
            collect_order_guards(&b.right, pos_out, &mut dummy);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            let mut dummy = BTreeSet::new();
            collect_order_guards(&b.left, &mut dummy, neg_out);
            collect_order_guards(&b.right, &mut dummy, neg_out);
        }
        Expr::Binary(b) => {
            let (lo, hi) = (expr_root_name(&b.left), expr_root_name(&b.right));
            if lo.is_empty() || hi.is_empty() {
                return;
            }
            match b.op {
                syn::BinOp::Le(_) | syn::BinOp::Lt(_) => {
                    pos_out.insert((lo.clone(), hi.clone()));
                    neg_out.insert((hi, lo));
                }
                syn::BinOp::Ge(_) | syn::BinOp::Gt(_) => {
                    pos_out.insert((hi.clone(), lo.clone()));
                    neg_out.insert((lo, hi));
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn block_tail_expr(b: &syn::Block) -> Option<&Expr> {
    match b.stmts.last() {
        Some(syn::Stmt::Expr(ex, None)) => Some(ex),
        _ => None,
    }
}

pub(super) fn expr_is_guaranteed_finite_if(
    expr: &Expr,
    finite_vars: &BTreeSet<String>,
    consts: &BTreeMap<String, f64>,
    bound_locals: &BTreeSet<String>,
) -> bool {
    let Expr::If(e) = strip_wrappers(expr) else {
        return false;
    };
    let Some((_, else_expr)) = &e.else_branch else {
        return false;
    };
    let branch_ok = |ex: &Expr| {
        eval_const_numeric(ex, consts, Some(bound_locals), 0).is_some()
            || (!expr_root_name(ex).is_empty() && finite_vars.contains(&expr_root_name(ex)))
    };
    block_tail_expr(&e.then_branch).is_some_and(branch_ok)
        && match strip_wrappers(else_expr) {
            Expr::Block(b) => block_tail_expr(&b.block).is_some_and(branch_ok),
            other => branch_ok(other),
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
    GePeer(String),
    LePeer(String),
    GeLit(f64),
    LeLit(f64),
}

pub(super) fn clamp_peer_bound(
    expr: &Expr,
    consts: &BTreeMap<String, f64>,
    bound_locals: &BTreeSet<String>,
) -> Option<ClampBound> {
    let stripped = strip_wrappers(expr);
    if let Expr::If(e) = stripped
        && let Some((_, else_expr)) = &e.else_branch
        && let Some(syn::Stmt::Expr(then_ex, None)) = e.then_branch.stmts.last()
    {
        let else_ex = match strip_wrappers(else_expr) {
            Expr::Block(b) => match b.block.stmts.last() {
                Some(syn::Stmt::Expr(ex, None)) => ex,
                _ => return None,
            },
            other => other,
        };
        if let (Some(a), Some(b)) = (
            clamp_branch_lower_lit(then_ex, consts, bound_locals),
            clamp_branch_lower_lit(else_ex, consts, bound_locals),
        ) {
            return Some(ClampBound::GeLit(a.min(b)));
        }
        if let (Some(a), Some(b)) = (
            clamp_branch_upper_lit(then_ex, consts, bound_locals),
            clamp_branch_upper_lit(else_ex, consts, bound_locals),
        ) {
            return Some(ClampBound::LeLit(a.max(b)));
        }
    }
    let Expr::MethodCall(mc) = stripped else {
        return None;
    };
    if mc.args.len() != 1 {
        return None;
    }
    let arg = mc.args.first()?;
    if let Some(lit_val) = eval_const_numeric(arg, consts, Some(bound_locals), 0) {
        return match mc.method.to_string().as_str() {
            "max" => Some(ClampBound::GeLit(lit_val)),
            "min" => Some(ClampBound::LeLit(lit_val)),
            _ => None,
        };
    }
    let peer = expr_root_name(arg);
    if !peer.is_empty() {
        return match mc.method.to_string().as_str() {
            "max" => Some(ClampBound::GePeer(peer)),
            "min" => Some(ClampBound::LePeer(peer)),
            _ => None,
        };
    }
    None
}

fn clamp_branch_lower_lit(
    expr: &Expr,
    consts: &BTreeMap<String, f64>,
    bound_locals: &BTreeSet<String>,
) -> Option<f64> {
    if let Some(v) = eval_const_numeric(expr, consts, Some(bound_locals), 0) {
        return Some(v);
    }
    match clamp_peer_bound(expr, consts, bound_locals) {
        Some(ClampBound::GeLit(v)) => Some(v),
        _ => None,
    }
}

fn clamp_branch_upper_lit(
    expr: &Expr,
    consts: &BTreeMap<String, f64>,
    bound_locals: &BTreeSet<String>,
) -> Option<f64> {
    if let Some(v) = eval_const_numeric(expr, consts, Some(bound_locals), 0) {
        return Some(v);
    }
    match clamp_peer_bound(expr, consts, bound_locals) {
        Some(ClampBound::LeLit(v)) => Some(v),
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

pub(super) struct ClampCheckCtx<'a> {
    pub(super) ordered: &'a BTreeMap<String, ClampBound>,
    pub(super) ordered_pairs: &'a BTreeSet<(String, String)>,
    pub(super) finite_vars: &'a BTreeSet<String>,
    pub(super) int_locals: &'a BTreeSet<String>,
    pub(super) nan_locals: &'a BTreeSet<String>,
    pub(super) bound_locals: &'a BTreeSet<String>,
    pub(super) file_consts: &'a BTreeMap<String, f64>,
}

pub(super) fn is_clamp_ordered(
    ctx: &ClampCheckCtx<'_>,
    receiver: &Expr,
    lo: &Expr,
    hi: &Expr,
) -> bool {
    if is_nan_expr(lo, ctx.nan_locals) || is_nan_expr(hi, ctx.nan_locals) {
        return false;
    }
    let lo_lit = eval_const_numeric(lo, ctx.file_consts, Some(ctx.bound_locals), 0);
    let hi_lit = eval_const_numeric(hi, ctx.file_consts, Some(ctx.bound_locals), 0);
    if let (Some(lv), Some(hv)) = (lo_lit, hi_lit) {
        return lv <= hv;
    }
    if is_int_expr(receiver, ctx.int_locals)
        || is_int_expr(lo, ctx.int_locals)
        || is_int_expr(hi, ctx.int_locals)
    {
        return true;
    }
    let lo_name = expr_root_name(lo);
    let hi_name = expr_root_name(hi);
    let ordered = ctx.ordered;
    let hi_ge_lo = !lo_name.is_empty()
        && matches!(ordered.get(&hi_name), Some(ClampBound::GePeer(p)) if p == &lo_name);
    let lo_le_hi = !hi_name.is_empty()
        && matches!(ordered.get(&lo_name), Some(ClampBound::LePeer(p)) if p == &hi_name);
    if hi_ge_lo || lo_le_hi {
        return true;
    }
    let in_hi = !lo_name.is_empty()
        && matches!(clamp_peer_bound(hi, ctx.file_consts, ctx.bound_locals), Some(ClampBound::GePeer(ref p)) if p == &lo_name);
    let in_lo = !hi_name.is_empty()
        && matches!(clamp_peer_bound(lo, ctx.file_consts, ctx.bound_locals), Some(ClampBound::LePeer(ref p)) if p == &hi_name);
    if in_hi || in_lo {
        return true;
    }
    if let Some(lv) = lo_lit
        && (matches!(ordered.get(&hi_name), Some(ClampBound::GeLit(hv)) if lv <= *hv)
            || matches!(clamp_peer_bound(hi, ctx.file_consts, ctx.bound_locals), Some(ClampBound::GeLit(hv)) if lv <= hv))
    {
        return true;
    }
    if let Some(hv) = hi_lit
        && (matches!(ordered.get(&lo_name), Some(ClampBound::LeLit(lv)) if *lv <= hv)
            || matches!(clamp_peer_bound(lo, ctx.file_consts, ctx.bound_locals), Some(ClampBound::LeLit(lv)) if lv <= hv))
    {
        return true;
    }
    !lo_name.is_empty()
        && !hi_name.is_empty()
        && ctx
            .ordered_pairs
            .contains(&(lo_name.clone(), hi_name.clone()))
        && ctx.finite_vars.contains(&lo_name)
        && ctx.finite_vars.contains(&hi_name)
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
