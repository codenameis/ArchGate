use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Block, Expr, Stmt, Type};

pub(super) struct AstScan<'a> {
    names: &'a [&'a str],
    targets: Option<&'a BTreeSet<String>>,
    hit: Option<String>,
}

impl AstScan<'_> {
    pub(super) fn type_has(ty: &Type, names: &[&str]) -> bool {
        let mut s = AstScan {
            names,
            targets: None,
            hit: None,
        };
        s.visit_type(ty);
        s.hit.is_some()
    }
    pub(super) fn find_ident(expr: &Expr, targets: &BTreeSet<String>) -> Option<String> {
        let mut s = AstScan {
            names: &[],
            targets: Some(targets),
            hit: None,
        };
        s.visit_expr(expr);
        s.hit
    }
    pub(super) fn has_method(block: Option<&Block>, expr: Option<&Expr>, names: &[&str]) -> bool {
        let mut s = AstScan {
            names,
            targets: None,
            hit: None,
        };
        if let Some(b) = block {
            s.visit_block(b);
        }
        if let Some(e) = expr {
            s.visit_expr(e);
        }
        s.hit.is_some()
    }
}

impl<'ast> Visit<'ast> for AstScan<'_> {
    fn visit_path_segment(&mut self, node: &'ast syn::PathSegment) {
        let name = node.ident.to_string();
        if self.targets.is_none() && self.hit.is_none() && self.names.contains(&name.as_str()) {
            self.hit = Some(name);
        }
        visit::visit_path_segment(self, node);
    }
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(t) = self.targets
            && self.hit.is_none()
            && let Some(id) = node.path.get_ident()
        {
            let name = id.to_string();
            if t.contains(&name) {
                self.hit = Some(name);
            }
        }
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if self.targets.is_none() && self.hit.is_none() && self.names.contains(&name.as_str()) {
            self.hit = Some(name);
        }
        visit::visit_expr_method_call(self, node);
    }
}

pub(super) fn path_is(path: &syn::Path, patterns: &[&[&str]]) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    patterns.contains(&refs.as_slice())
}

pub(super) fn expr_dotted_path(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Field(ef) => {
            let base = expr_dotted_path(&ef.base)?;
            let member = match &ef.member {
                syn::Member::Named(m) => m.to_string(),
                syn::Member::Unnamed(i) => i.index.to_string(),
            };
            Some(format!("{base}.{member}"))
        }
        _ => None,
    }
}

pub(super) fn collect_utf8_guards(
    expr: &Expr,
    pos_out: &mut BTreeSet<String>,
    neg_out: &mut BTreeSet<String>,
) {
    match unwrap_expr(expr) {
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            collect_utf8_guards(&u.expr, neg_out, pos_out);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            let mut dummy = BTreeSet::new();
            collect_utf8_guards(&b.left, pos_out, &mut dummy);
            collect_utf8_guards(&b.right, pos_out, &mut dummy);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            let mut dummy = BTreeSet::new();
            collect_utf8_guards(&b.left, &mut dummy, neg_out);
            collect_utf8_guards(&b.right, &mut dummy, neg_out);
        }
        Expr::MethodCall(mc)
            if matches!(
                mc.method.to_string().as_str(),
                "is_char_boundary" | "char_indices" | "is_ascii"
            ) && (mc.args.is_empty() || mc.method == "is_char_boundary") =>
        {
            if let Some(target) = expr_dotted_path(&mc.receiver) {
                pos_out.insert(target);
            }
        }
        Expr::MethodCall(mc) if mc.method == "all" && mc.args.len() == 1 => {
            if let Some(target) = ascii_iter_target(&mc.receiver)
                && let Some(pred) = mc.args.first()
                && pred_proves_ascii(pred)
            {
                pos_out.insert(target);
            }
        }
        _ => {}
    }
}

fn ascii_iter_target(expr: &Expr) -> Option<String> {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return None;
    };
    if !mc.args.is_empty() {
        return None;
    }
    let m = mc.method.to_string();
    if matches!(m.as_str(), "bytes" | "chars") {
        return expr_dotted_path(&mc.receiver);
    }
    if m == "iter"
        && let Expr::MethodCall(inner) = unwrap_expr(&mc.receiver)
        && inner.method == "as_bytes"
        && inner.args.is_empty()
    {
        return expr_dotted_path(&inner.receiver);
    }
    None
}

const STD_ASCII_METHODS: [&str; 12] = [
    "is_ascii",
    "is_ascii_alphabetic",
    "is_ascii_uppercase",
    "is_ascii_lowercase",
    "is_ascii_alphanumeric",
    "is_ascii_digit",
    "is_ascii_octdigit",
    "is_ascii_hexdigit",
    "is_ascii_punctuation",
    "is_ascii_graphic",
    "is_ascii_whitespace",
    "is_ascii_control",
];

fn is_std_ascii_fn_path(path: &syn::Path) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let Some((last, prefix)) = segs.split_last() else {
        return false;
    };
    if !STD_ASCII_METHODS.contains(&last.as_str()) {
        return false;
    }
    matches!(
        prefix
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["u8" | "char"] | ["std" | "core", "primitive", "u8" | "char"]
    )
}

fn pred_proves_ascii(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(ep) => is_std_ascii_fn_path(&ep.path),
        Expr::Closure(cl) if cl.inputs.len() == 1 => {
            let Some(param) = cl.inputs.first().and_then(single_pat_ident) else {
                return false;
            };
            expr_proves_ascii_elem(&cl.body, &param)
        }
        _ => false,
    }
}

fn single_pat_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Reference(pr) => single_pat_ident(&pr.pat),
        syn::Pat::Type(pt) => single_pat_ident(&pt.pat),
        syn::Pat::Paren(pp) => single_pat_ident(&pp.pat),
        _ => None,
    }
}

fn expr_is_param_or_deref(expr: &Expr, param: &str) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_param_or_deref(&p.expr, param),
        Expr::Group(g) => expr_is_param_or_deref(&g.expr, param),
        Expr::Reference(r) => expr_is_param_or_deref(&r.expr, param),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
            expr_is_param_or_deref(&u.expr, param)
        }
        Expr::Path(ep) => ep.path.is_ident(param),
        _ => false,
    }
}

fn expr_is_ascii_lit(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(l) => match &l.lit {
            syn::Lit::Byte(b) => b.value().is_ascii(),
            syn::Lit::Char(c) => c.value().is_ascii(),
            syn::Lit::Int(i) => i.base10_parse::<u32>().is_ok_and(|v| v < 128),
            _ => false,
        },
        _ => false,
    }
}

fn pat_is_ascii_only(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Lit(l) => expr_is_ascii_lit(&syn::Expr::Lit(l.clone())),
        syn::Pat::Range(r) => {
            r.start.as_deref().is_some_and(expr_is_ascii_lit)
                && r.end.as_deref().is_some_and(expr_is_ascii_lit)
        }
        syn::Pat::Or(po) => !po.cases.is_empty() && po.cases.iter().all(pat_is_ascii_only),
        syn::Pat::Paren(pp) => pat_is_ascii_only(&pp.pat),
        syn::Pat::Reference(pr) => pat_is_ascii_only(&pr.pat),
        _ => false,
    }
}

fn expr_proves_ascii_elem(expr: &Expr, param: &str) -> bool {
    match unwrap_expr(expr) {
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            expr_proves_ascii_elem(&b.left, param) || expr_proves_ascii_elem(&b.right, param)
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            expr_proves_ascii_elem(&b.left, param) && expr_proves_ascii_elem(&b.right, param)
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Eq(_)) => {
            (expr_is_param_or_deref(&b.left, param) && expr_is_ascii_lit(&b.right))
                || (expr_is_param_or_deref(&b.right, param) && expr_is_ascii_lit(&b.left))
        }
        Expr::MethodCall(mc) if mc.args.is_empty() => {
            let m = mc.method.to_string();
            STD_ASCII_METHODS.contains(&m.as_str()) && expr_is_param_or_deref(&mc.receiver, param)
        }
        Expr::Call(c) if c.args.len() == 1 => {
            let Expr::Path(ep) = unwrap_expr(&c.func) else {
                return false;
            };
            is_std_ascii_fn_path(&ep.path)
                && c.args
                    .first()
                    .is_some_and(|a| expr_is_param_or_deref(a, param))
        }
        Expr::Macro(m)
            if m.mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "matches") =>
        {
            let Ok((target, pat)) = syn::parse::Parser::parse2(
                |input: syn::parse::ParseStream<'_>| {
                    let target: Expr = input.parse()?;
                    let _comma: syn::Token![,] = input.parse()?;
                    let pat = syn::Pat::parse_multi(input)?;
                    let _opt: Option<syn::Token![,]> = input.parse()?;
                    Ok((target, pat))
                },
                m.mac.tokens.clone(),
            ) else {
                return false;
            };
            expr_is_param_or_deref(&target, param) && pat_is_ascii_only(&pat)
        }
        _ => false,
    }
}

pub(in crate::audit) fn block_always_diverges(block: &Block) -> bool {
    let Some(last) = block.stmts.last() else {
        return false;
    };
    match last {
        Stmt::Expr(e, _) => {
            matches!(
                unwrap_expr(e),
                Expr::Return(_) | Expr::Break(_) | Expr::Continue(_)
            ) || matches!(
                unwrap_expr(e),
                Expr::Macro(m)
                    if m.mac.path.segments.last().is_some_and(|s| {
                        matches!(
                            s.ident.to_string().as_str(),
                            "panic" | "unreachable" | "todo" | "unimplemented"
                        )
                    })
            )
        }
        Stmt::Macro(m) => m.mac.path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        _ => false,
    }
}

pub(in crate::audit) fn collect_pat_idents(pat: &syn::Pat, out: &mut Vec<String>) {
    match pat {
        syn::Pat::Ident(pi) => {
            out.push(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        syn::Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        syn::Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        syn::Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        syn::Pat::Tuple(pt) => pt.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        syn::Pat::TupleStruct(pt) => pt.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        syn::Pat::Struct(ps) => ps
            .fields
            .iter()
            .for_each(|f| collect_pat_idents(&f.pat, out)),
        syn::Pat::Slice(ps) => ps.elems.iter().for_each(|p| collect_pat_idents(p, out)),
        syn::Pat::Or(po) => po.cases.iter().for_each(|p| collect_pat_idents(p, out)),
        _ => {}
    }
}

pub(in crate::audit) fn collect_cond_let_idents(expr: &Expr, out: &mut Vec<String>) {
    match unwrap_expr(expr) {
        Expr::Let(el) => collect_pat_idents(&el.pat, out),
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            collect_cond_let_idents(&b.left, out);
            collect_cond_let_idents(&b.right, out);
        }
        _ => {}
    }
}

pub(in crate::audit) fn is_compound_assign_op(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

pub(in crate::audit) fn pair_rest_index(
    idx: usize,
    lhs_len: usize,
    rhs_len: usize,
    rest_pos: Option<usize>,
) -> Option<usize> {
    match rest_pos {
        None => (idx < rhs_len).then_some(idx),
        Some(rp) if idx < rp => (idx < rhs_len).then_some(idx),
        Some(rp) if idx > rp => {
            let tail = lhs_len.checked_sub(idx)?;
            (rhs_len.saturating_add(1) >= lhs_len)
                .then(|| rhs_len.checked_sub(tail))
                .flatten()
        }
        Some(_) => None,
    }
}

pub(in crate::audit) fn collect_assign_lhs_paths(expr: &Expr, out: &mut Vec<String>) {
    match unwrap_expr(expr) {
        Expr::Tuple(t) => t
            .elems
            .iter()
            .for_each(|e| collect_assign_lhs_paths(e, out)),
        Expr::Array(a) => a
            .elems
            .iter()
            .for_each(|e| collect_assign_lhs_paths(e, out)),
        Expr::Struct(s) => s
            .fields
            .iter()
            .for_each(|f| collect_assign_lhs_paths(&f.expr, out)),
        Expr::Call(c) => c.args.iter().for_each(|e| collect_assign_lhs_paths(e, out)),
        other => {
            if let Some(p) = assign_lhs_path(other) {
                out.push(p);
            }
        }
    }
}

fn assign_lhs_path(expr: &Expr) -> Option<String> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => cur = &u.expr,
            _ => break,
        }
    }
    match cur {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Field(ef) => {
            let base = assign_lhs_path(&ef.base)?;
            let member = match &ef.member {
                syn::Member::Named(m) => m.to_string(),
                syn::Member::Unnamed(i) => i.index.to_string(),
            };
            Some(format!("{base}.{member}"))
        }
        _ => None,
    }
}

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}

pub(super) fn safe_utf8_index_target(
    rel_path: &str,
    expr: &Expr,
    char_boundary_fns: &super::WorkspaceCharBoundaryTable<'_>,
    safe_utf8_indices: &BTreeMap<String, BTreeSet<String>>,
    is_str_target: &dyn Fn(&str) -> bool,
) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if m == "unwrap_or_default" && mc.args.is_empty() {
                return safe_utf8_index_target(
                    rel_path,
                    &mc.receiver,
                    char_boundary_fns,
                    safe_utf8_indices,
                    is_str_target,
                );
            }
            if m == "unwrap_or"
                && let Some(fb) = mc.args.first()
            {
                let target = safe_utf8_index_target(
                    rel_path,
                    &mc.receiver,
                    char_boundary_fns,
                    safe_utf8_indices,
                    is_str_target,
                )?;
                return is_safe_utf8_endpoint(
                    rel_path,
                    fb,
                    &target,
                    safe_utf8_indices,
                    char_boundary_fns,
                )
                .then_some(target);
            }
            if matches!(
                m.as_str(),
                "floor_char_boundary" | "ceil_char_boundary" | "find" | "rfind"
            ) {
                return expr_dotted_path(&mc.receiver).filter(|p| is_str_target(p));
            }
            None
        }
        Expr::Call(call) => {
            let Expr::Path(ep) = &*call.func else {
                return None;
            };
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let param_idx = char_boundary_fns.resolve_str_param_idx(rel_path, &segs)?;
            let arg = call.args.get(param_idx)?;
            expr_dotted_path(arg).filter(|p| is_str_target(p))
        }
        _ => None,
    }
}

pub(super) fn is_safe_utf8_endpoint(
    rel_path: &str,
    expr: &Expr,
    target: &str,
    safe_utf8_indices: &BTreeMap<String, BTreeSet<String>>,
    char_boundary_fns: &super::WorkspaceCharBoundaryTable<'_>,
) -> bool {
    let e = unwrap_expr(expr);
    if matches!(e, Expr::Lit(l) if matches!(&l.lit, syn::Lit::Int(i) if i.base10_parse::<u64>().ok() == Some(0)))
    {
        return true;
    }
    if let Expr::MethodCall(mc) = e
        && mc.method == "len"
        && mc.args.is_empty()
        && expr_dotted_path(&mc.receiver).as_deref() == Some(target)
    {
        return true;
    }
    if let Expr::Path(ep) = e
        && let Some(id) = ep.path.get_ident()
        && safe_utf8_indices
            .get(target)
            .is_some_and(|set| set.contains(&id.to_string()))
    {
        return true;
    }
    safe_utf8_index_target(rel_path, e, char_boundary_fns, safe_utf8_indices, &|p| {
        p == target
    })
    .is_some()
}

pub(super) fn safe_utf8_iter_target(expr: &Expr) -> Option<String> {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return None;
    };
    if matches!(
        mc.method.to_string().as_str(),
        "char_indices" | "match_indices"
    ) {
        expr_dotted_path(&mc.receiver)
    } else {
        None
    }
}
