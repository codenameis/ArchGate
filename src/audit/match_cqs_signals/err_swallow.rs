use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::{
    CRITICAL_FALLIBLE_METHODS, CRITICAL_FALLIBLE_PREFIXES, SignalFinding, WorkspaceResultTable,
    push_sig,
};

pub(super) fn inspect_err_swallows(
    rel_path: &str,
    items: &[Item],
    result_table: &WorkspaceResultTable<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    let mut struct_field_types = BTreeMap::new();
    collect_struct_field_types(items, &mut struct_field_types);
    let mut v = SwallowVis {
        rel_path,
        result_table,
        struct_field_types,
        current_owner: None,
        local_types: BTreeMap::new(),
        findings,
    };
    for item in items {
        v.visit_item(item);
    }
}

#[derive(Clone)]
enum VarType {
    Named(Vec<String>),
    Option(Box<VarType>),
    Result(Box<VarType>),
}

struct SwallowVis<'a> {
    rel_path: &'a str,
    result_table: &'a WorkspaceResultTable<'a>,
    struct_field_types: BTreeMap<(String, String), VarType>,
    current_owner: Option<String>,
    local_types: BTreeMap<String, VarType>,
    findings: &'a mut Vec<SignalFinding>,
}

impl SwallowVis<'_> {
    fn infer_expr_type(&self, expr: &Expr) -> Option<VarType> {
        match expr {
            Expr::Paren(p) => self.infer_expr_type(&p.expr),
            Expr::Group(g) => self.infer_expr_type(&g.expr),
            Expr::Reference(r) => self.infer_expr_type(&r.expr),
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => self.infer_expr_type(&u.expr),
            Expr::Try(t) => match self.infer_expr_type(&t.expr)? {
                VarType::Option(inner) | VarType::Result(inner) => Some(*inner),
                VarType::Named(_) => None,
            },
            Expr::Path(ep) => {
                let id = ep.path.get_ident()?.to_string();
                if id == "self" {
                    return self.current_owner.clone().map(|o| VarType::Named(vec![o]));
                }
                self.local_types.get(&id).cloned()
            }
            Expr::Field(ef) => {
                let VarType::Named(owner_segs) = self.infer_expr_type(&ef.base)? else {
                    return None;
                };
                let owner = owner_segs.last()?.clone();
                let syn::Member::Named(m) = &ef.member else {
                    return None;
                };
                self.struct_field_types
                    .get(&(owner, m.to_string()))
                    .cloned()
            }
            Expr::Struct(es) => Some(VarType::Named(
                es.path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect(),
            )),
            Expr::Call(c) => self.infer_call_type(c),
            _ => None,
        }
    }

    fn infer_call_type(&self, c: &syn::ExprCall) -> Option<VarType> {
        let Expr::Path(ep) = &*c.func else {
            return None;
        };
        let segs = &ep.path.segments;
        if segs.len() == 1
            && segs.first().is_some_and(|s| s.ident == "Some")
            && let Some(arg) = c.args.first()
        {
            return self
                .infer_expr_type(arg)
                .map(|inner| VarType::Option(Box::new(inner)));
        }
        if segs.len() == 1
            && segs.first().is_some_and(|s| s.ident == "Ok")
            && let Some(arg) = c.args.first()
        {
            return self
                .infer_expr_type(arg)
                .map(|inner| VarType::Result(Box::new(inner)));
        }
        if segs.len() >= 2
            && let Some(leaf) = segs.last()
            && matches!(leaf.ident.to_string().as_str(), "new" | "default")
            && let Some(owner) = segs.get(segs.len() - 2)
            && owner
                .ident
                .to_string()
                .chars()
                .next()
                .is_some_and(char::is_uppercase)
        {
            let segs_vec: Vec<String> = segs.iter().map(|s| s.ident.to_string()).collect();
            if !self
                .result_table
                .call_returns_result(self.rel_path, &segs_vec)
            {
                let owner_segs = segs_vec
                    .get(..segs_vec.len().saturating_sub(1))
                    .unwrap_or(&[])
                    .to_vec();
                return Some(VarType::Named(owner_segs));
            }
        }
        None
    }

    fn bind_pat_type(&mut self, pat: &Pat, ty: Option<VarType>) {
        match pat {
            Pat::Type(pt) => {
                let ann = extract_var_type(&pt.ty);
                self.bind_pat_type(&pt.pat, ann.or(ty));
            }
            Pat::Reference(pr) => self.bind_pat_type(&pr.pat, ty),
            Pat::Paren(pp) => self.bind_pat_type(&pp.pat, ty),
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                if let Some(vt) = ty {
                    self.local_types.insert(name, vt);
                } else {
                    self.local_types.remove(&name);
                }
                if let Some((_, sub)) = &pi.subpat {
                    self.bind_pat_type(sub, None);
                }
            }
            Pat::TupleStruct(ts) => {
                let leaf = ts.path.segments.last().map(|s| s.ident.to_string());
                let inner = match (leaf.as_deref(), ty) {
                    (Some("Some"), Some(VarType::Option(i)))
                    | (Some("Ok"), Some(VarType::Result(i))) => Some(*i),
                    _ => None,
                };
                let mut iter = ts.elems.iter();
                if let Some(first) = iter.next() {
                    self.bind_pat_type(first, inner);
                }
                for rest in iter {
                    self.bind_pat_type(rest, None);
                }
            }
            Pat::Tuple(pt) => pt.elems.iter().for_each(|p| self.bind_pat_type(p, None)),
            Pat::Struct(ps) => ps
                .fields
                .iter()
                .for_each(|f| self.bind_pat_type(&f.pat, None)),
            Pat::Slice(ps) => ps.elems.iter().for_each(|p| self.bind_pat_type(p, None)),
            Pat::Or(po) => po.cases.iter().for_each(|p| self.bind_pat_type(p, None)),
            _ => {}
        }
    }

    fn bind_cond_lets(&mut self, cond: &Expr) {
        match cond {
            Expr::Let(el) => {
                let ty = self.infer_expr_type(&el.expr);
                self.bind_pat_type(&el.pat, ty);
            }
            Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
                self.bind_cond_lets(&b.left);
                self.bind_cond_lets(&b.right);
            }
            Expr::Paren(p) => self.bind_cond_lets(&p.expr),
            Expr::Group(g) => self.bind_cond_lets(&g.expr),
            _ => {}
        }
    }

    fn check_wild_local(&mut self, init: &syn::LocalInit) {
        let swallowed = match &*init.expr {
            Expr::Call(call) => {
                if let Expr::Path(ep) = &*call.func {
                    let segs: Vec<String> = ep
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    self.result_table
                        .call_returns_result(self.rel_path, &segs)
                        .then(|| segs.join("::"))
                } else {
                    None
                }
            }
            Expr::MethodCall(mc) => {
                let m = mc.method.to_string();
                let proven_non_res = matches!(
                    self.infer_expr_type(&mc.receiver),
                    Some(VarType::Named(owner_segs))
                        if self.result_table.resolved_type_method_is_proven_non_result(
                            self.rel_path,
                            &owner_segs,
                            &m,
                        )
                );
                ((CRITICAL_FALLIBLE_METHODS.contains(&m.as_str())
                    || CRITICAL_FALLIBLE_PREFIXES.iter().any(|p| m.starts_with(p)))
                    && !proven_non_res)
                    .then_some(format!(".{m}()"))
            }
            _ => None,
        };
        if let Some(target) = swallowed {
            push_sig(
                self.findings,
                "SIG-ERR-SWALLOW-001",
                self.rel_path,
                init.expr.span().start().line,
                target.clone(),
                format!("fallible call `{target}` result silently discarded via `let _ = ...`"),
            );
        }
    }
}

impl<'ast> Visit<'ast> for SwallowVis<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = match node {
            Item::Mod(m) => m.attrs.as_slice(),
            Item::Fn(f) => f.attrs.as_slice(),
            Item::Impl(i) => i.attrs.as_slice(),
            _ => &[],
        };
        if attrs_have_cfg_test(attrs)
            || matches!(node, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr))
        {
            return;
        }
        match node {
            Item::Impl(imp) => {
                let prev_owner = self.current_owner.take();
                self.current_owner = impl_self_owner(&imp.self_ty);
                visit::visit_item(self, node);
                self.current_owner = prev_owner;
            }
            Item::Fn(f) => {
                let prev_owner = self.current_owner.take();
                let prev_locals = std::mem::take(&mut self.local_types);
                for arg in &f.sig.inputs {
                    if let syn::FnArg::Typed(pt) = arg {
                        let ty = extract_var_type(&pt.ty);
                        self.bind_pat_type(&pt.pat, ty);
                    }
                }
                visit::visit_block(self, &f.block);
                self.local_types = prev_locals;
                self.current_owner = prev_owner;
            }
            _ => visit::visit_item(self, node),
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if attrs_have_cfg_test(&node.attrs) || node.attrs.iter().any(is_test_fn_attr) {
            return;
        }
        let prev_locals = std::mem::take(&mut self.local_types);
        for arg in &node.sig.inputs {
            if let syn::FnArg::Typed(pt) = arg {
                let ty = extract_var_type(&pt.ty);
                self.bind_pat_type(&pt.pat, ty);
            }
        }
        visit::visit_block(self, &node.block);
        self.local_types = prev_locals;
    }

    fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
        let saved = self.local_types.clone();
        visit::visit_expr_block(self, node);
        self.local_types = saved;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);
        let saved = self.local_types.clone();
        self.bind_cond_lets(&node.cond);
        self.visit_block(&node.then_branch);
        self.local_types = saved;
        if let Some((_, el)) = &node.else_branch {
            let saved_el = self.local_types.clone();
            self.visit_expr(el);
            self.local_types = saved_el;
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.visit_expr(&node.cond);
        let saved = self.local_types.clone();
        self.bind_cond_lets(&node.cond);
        self.visit_block(&node.body);
        self.local_types = saved;
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let saved = self.local_types.clone();
        self.bind_pat_type(&node.pat, None);
        self.visit_block(&node.body);
        self.local_types = saved;
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let scrut_ty = self.infer_expr_type(&node.expr);
        for arm in &node.arms {
            let saved = self.local_types.clone();
            self.bind_pat_type(&arm.pat, scrut_ty.clone());
            if let Some((_, g)) = &arm.guard {
                self.visit_expr(g);
            }
            self.visit_expr(&arm.body);
            self.local_types = saved;
        }
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let saved = self.local_types.clone();
        for pat in &node.inputs {
            self.bind_pat_type(pat, None);
        }
        self.visit_expr(&node.body);
        self.local_types = saved;
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, div)) = &init.diverge {
                self.visit_expr(div);
            }
        }
        if matches!(node.pat, Pat::Wild(_))
            && let Some(init) = &node.init
        {
            self.check_wild_local(init);
        } else {
            let ty = node
                .init
                .as_ref()
                .and_then(|i| self.infer_expr_type(&i.expr));
            self.bind_pat_type(&node.pat, ty);
        }
    }
}

fn extract_var_type(ty: &syn::Type) -> Option<VarType> {
    match ty {
        syn::Type::Reference(r) => extract_var_type(&r.elem),
        syn::Type::Paren(p) => extract_var_type(&p.elem),
        syn::Type::Group(g) => extract_var_type(&g.elem),
        syn::Type::Path(tp) => {
            let last = tp.path.segments.last()?;
            let name = last.ident.to_string();
            let first_arg_ty = || match &last.arguments {
                syn::PathArguments::AngleBracketed(ab) => ab.args.iter().find_map(|a| match a {
                    syn::GenericArgument::Type(t) => extract_var_type(t),
                    _ => None,
                }),
                _ => None,
            };
            match name.as_str() {
                "Box" | "Arc" | "Rc" => first_arg_ty(),
                "Option" => first_arg_ty().map(|inner| VarType::Option(Box::new(inner))),
                "Result" | "IoResult" => {
                    first_arg_ty().map(|inner| VarType::Result(Box::new(inner)))
                }
                _ => Some(VarType::Named(
                    tp.path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect(),
                )),
            }
        }
        _ => None,
    }
}

fn impl_self_owner(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Reference(r) => impl_self_owner(&r.elem),
        _ => None,
    }
}

fn collect_struct_field_types(items: &[Item], out: &mut BTreeMap<(String, String), VarType>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_struct_field_types(inner, out);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                let sname = s.ident.to_string();
                if let syn::Fields::Named(named) = &s.fields {
                    for f in &named.named {
                        if let Some(id) = &f.ident
                            && let Some(vt) = extract_var_type(&f.ty)
                        {
                            out.insert((sname.clone(), id.to_string()), vt);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
