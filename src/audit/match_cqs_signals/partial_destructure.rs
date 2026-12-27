use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, spanned::Spanned};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::super::signals::SignalFinding;
use super::push_sig;

pub(super) fn inspect_partial_destructures(
    rel_path: &str,
    items: &[Item],
    findings: &mut Vec<SignalFinding>,
) {
    struct PartialVis<'a> {
        rel_path: &'a str,
        findings: &'a mut Vec<SignalFinding>,
    }
    impl<'ast> Visit<'ast> for PartialVis<'_> {
        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            self.visit_expr(&node.expr);
            for arm in &node.arms {
                if !arm_is_thin_wildcard_dispatch(&node.expr, arm) {
                    self.visit_pat(&arm.pat);
                }
                if let Some((_, guard)) = &arm.guard {
                    self.visit_expr(guard);
                }
                self.visit_expr(&arm.body);
            }
        }
        fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
            if node.rest.is_some() {
                let path = node
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                push_sig(
                    self.findings,
                    "SIG-PARTIAL-DESTRUCTURE-001",
                    self.rel_path,
                    node.span().start().line,
                    format!("{path} {{ .. }}"),
                    format!(
                        "partial destructure `{path} {{ .. }}` inside hash/eq/damage logic silently skips fields"
                    ),
                );
            }
            visit::visit_pat_struct(self, node);
        }
    }

    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    inspect_partial_destructures(rel_path, inner, findings);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs)
                    && !f.attrs.iter().any(is_test_fn_attr)
                    && is_exhaustive_hash_or_eq_fn(&f.sig.ident.to_string()) =>
            {
                PartialVis { rel_path, findings }.visit_block(&f.block);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let is_hash_or_eq_impl = imp.trait_.as_ref().is_some_and(|(_, p, _)| {
                    p.segments.last().is_some_and(|s| {
                        matches!(s.ident.to_string().as_str(), "Hash" | "PartialEq")
                    })
                });
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && (is_hash_or_eq_impl
                            || is_exhaustive_hash_or_eq_fn(&f.sig.ident.to_string()))
                    {
                        PartialVis { rel_path, findings }.visit_block(&f.block);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_exhaustive_hash_or_eq_fn(name: &str) -> bool {
    name.contains("hash")
        || name.contains("fingerprint")
        || name.contains("damage")
        || name == "eq"
        || name.starts_with("eq_")
        || name.ends_with("_eq")
        || name.contains("_eq_")
}

fn peel_expr_root_ident(mut expr: &Expr) -> Option<String> {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            Expr::Path(ep) => return ep.path.get_ident().map(ToString::to_string),
            _ => return None,
        }
    }
}

fn pat_is_wildcard_dispatch_case(pat: &syn::Pat) -> (bool, bool) {
    match pat {
        syn::Pat::Struct(ps) => {
            let ok = ps.fields.is_empty() && ps.rest.is_some();
            (ok, ok)
        }
        syn::Pat::Or(po) => {
            let (mut all_ok, mut saw_struct) = (true, false);
            for case in &po.cases {
                let (ok, is_st) = pat_is_wildcard_dispatch_case(case);
                all_ok &= ok;
                saw_struct |= is_st;
            }
            (all_ok && !po.cases.is_empty(), saw_struct)
        }
        syn::Pat::Path(_) => (true, false),
        syn::Pat::TupleStruct(ts) => {
            let ok = ts
                .elems
                .iter()
                .all(|e| matches!(e, syn::Pat::Wild(_) | syn::Pat::Rest(_)));
            (ok, false)
        }
        _ => (false, false),
    }
}

const DECOY_CALL_LEAVES: &str =
    "drop forget Some Ok Err discriminant size_of_val align_of_val needs_drop type_id";
const DECOY_QUALIFIED_CALLS: &str = "Box::new Arc::new Rc::new Cell::new RefCell::new";
const DECOY_DISPATCH_METHODS: &str = "clone len is_empty to_owned to_string as_str as_ref as_bytes iter chars bytes abs min max clamp trim trim_start trim_end to_lowercase to_uppercase to_ascii_lowercase to_ascii_uppercase first last into";

fn is_decoy_dispatch_call(ep: &syn::ExprPath) -> bool {
    let name = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let leaf = name.rsplit("::").next().unwrap_or(name.as_str());
    DECOY_CALL_LEAVES.split(' ').any(|c| c == leaf)
        || DECOY_QUALIFIED_CALLS
            .split(' ')
            .any(|c| name == c || name.strip_suffix(c).is_some_and(|p| p.ends_with("::")))
}

pub(in crate::audit) fn arm_is_thin_wildcard_dispatch(scrutinee: &Expr, arm: &syn::Arm) -> bool {
    let Some(target) = peel_expr_root_ident(scrutinee) else {
        return false;
    };
    let (ok, saw_struct) = pat_is_wildcard_dispatch_case(&arm.pat);
    if !ok || !saw_struct {
        return false;
    }
    let mut body = &*arm.body;
    if let Expr::Block(b) = body
        && b.block.stmts.len() == 1
        && let Some(syn::Stmt::Expr(inner, _)) = b.block.stmts.first()
    {
        body = inner;
    }
    match body {
        Expr::Call(call) => {
            let Expr::Path(ep) = &*call.func else {
                return false;
            };
            if is_decoy_dispatch_call(ep) {
                return false;
            }
            call.args
                .iter()
                .any(|arg| peel_expr_root_ident(arg).as_deref() == Some(target.as_str()))
        }
        Expr::MethodCall(mc) => {
            let method = mc.method.to_string();
            if DECOY_DISPATCH_METHODS.split(' ').any(|m| m == method) {
                return false;
            }
            peel_expr_root_ident(&mc.receiver).as_deref() == Some(target.as_str())
                || mc
                    .args
                    .iter()
                    .any(|arg| peel_expr_root_ident(arg).as_deref() == Some(target.as_str()))
        }
        _ => false,
    }
}
