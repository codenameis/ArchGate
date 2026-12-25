use std::collections::BTreeSet;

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
                "is_char_boundary" | "char_indices"
            ) =>
        {
            if let Some(target) = expr_dotted_path(&mc.receiver) {
                pos_out.insert(target);
            }
        }
        _ => {}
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
