use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Block, Expr, FnArg, GenericArgument, Item, Pat, PathArguments, ReturnType, Stmt, Type};

use crate::graph::ReturnTypeKind;
use crate::scip::{self, ScipIndex, ScipTruncateType};

use super::mod_index::WorkspaceReturnTable;
use super::signals::SignalFinding;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalType {
    Vec,
    String,
    Other,
    OpaqueExternal,
}

pub(super) struct TruncateFileCtx<'a> {
    pub(super) rel_path: &'a str,
    pub(super) ret_table: &'a WorkspaceReturnTable<'a>,
    pub(super) scip: Option<&'a ScipIndex>,
    pub(super) struct_fields: &'a BTreeMap<(String, String), LocalType>,
}

pub(super) fn analyze_fn_truncate(
    owner: Option<&str>,
    sig: &syn::Signature,
    block: &Block,
    ctx: &TruncateFileCtx<'_>,
    findings: &mut Vec<SignalFinding>,
    skipped: &mut BTreeSet<String>,
) {
    let mut vars = BTreeMap::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && let Pat::Ident(pi) = &*pt.pat
        {
            vars.insert(
                pi.ident.to_string(),
                (classify_syn_type(&pt.ty, 0), struct_type_name(&pt.ty)),
            );
        }
    }
    let fn_returns_vec = matches!(&sig.output, ReturnType::Type(_, ty) if classify_syn_type(ty, 0) == LocalType::Vec);
    let mut visitor = PostTruncateVisitor {
        owner,
        fn_returns_vec,
        ctx,
        vars,
        read_before: BTreeSet::new(),
        after_stack: Vec::new(),
        findings,
        skipped,
    };
    visitor.visit_block(block);
}

struct PostTruncateVisitor<'a, 'ast> {
    owner: Option<&'a str>,
    fn_returns_vec: bool,
    ctx: &'a TruncateFileCtx<'a>,
    vars: BTreeMap<String, (LocalType, Option<String>)>,
    read_before: BTreeSet<String>,
    after_stack: Vec<&'ast [Stmt]>,
    findings: &'a mut Vec<SignalFinding>,
    skipped: &'a mut BTreeSet<String>,
}

impl PostTruncateVisitor<'_, '_> {
    fn resolve_recv_type(&self, recv_expr: &Expr, recv_key: Option<&str>) -> LocalType {
        if let Some(k) = recv_key {
            if let Some((base, field)) = k.split_once('.')
                && let Some(owner) = if base == "self" {
                    self.owner
                } else {
                    self.vars.get(base).and_then(|(_, st)| st.as_deref())
                }
                && let Some(&ft) = self
                    .ctx
                    .struct_fields
                    .get(&(owner.to_owned(), field.to_owned()))
            {
                return ft;
            }
            if let Some(&(vt, _)) = self.vars.get(k) {
                return vt;
            }
        }
        self.infer_expr_type(recv_expr)
    }

    fn infer_expr_type(&self, raw: &Expr) -> LocalType {
        let mut expr = raw;
        loop {
            expr = match expr {
                Expr::Paren(p) => &p.expr,
                Expr::Group(g) => &g.expr,
                Expr::Reference(r) => &r.expr,
                Expr::Try(t) => &t.expr,
                Expr::Await(a) => &a.base,
                _ => break,
            };
        }
        match expr {
            Expr::Path(ep) => ep
                .path
                .get_ident()
                .and_then(|id| self.vars.get(&id.to_string()).map(|(t, _)| *t))
                .unwrap_or(LocalType::OpaqueExternal),
            Expr::Lit(_) | Expr::Struct(_) | Expr::Array(_) | Expr::Tuple(_) => LocalType::Other,
            Expr::Macro(mac) => match mac
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .as_deref()
            {
                Some("vec") => LocalType::Vec,
                Some("format") => LocalType::String,
                _ => LocalType::OpaqueExternal,
            },
            Expr::Call(call) => self.infer_call_expr_type(call),
            Expr::MethodCall(mc) => self.infer_method_expr_type(mc),
            _ => LocalType::OpaqueExternal,
        }
    }

    fn infer_call_expr_type(&self, call: &syn::ExprCall) -> LocalType {
        let Expr::Path(ep) = &*call.func else {
            return LocalType::OpaqueExternal;
        };
        let segs: Vec<String> = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if matches!(segs.first().map(String::as_str), Some("Vec"))
            || segs.windows(2).any(|w| w == ["vec", "Vec"])
        {
            return LocalType::Vec;
        }
        if matches!(segs.first().map(String::as_str), Some("String"))
            || segs.windows(2).any(|w| w == ["string", "String"])
        {
            return LocalType::String;
        }
        match self.ctx.ret_table.resolve_call(self.ctx.rel_path, &segs) {
            Some(ReturnTypeKind::Vec) => LocalType::Vec,
            Some(ReturnTypeKind::String) => LocalType::String,
            Some(ReturnTypeKind::Other) => LocalType::Other,
            None => LocalType::OpaqueExternal,
        }
    }

    fn infer_method_expr_type(&self, mc: &syn::ExprMethodCall) -> LocalType {
        match mc.method.to_string().as_str() {
            "to_vec" => LocalType::Vec,
            "to_string" => LocalType::String,
            "to_owned"
                if matches!(&*mc.receiver, Expr::Lit(_))
                    || self.infer_expr_type(&mc.receiver) == LocalType::String =>
            {
                LocalType::String
            }
            "collect" => mc
                .turbofish
                .as_ref()
                .and_then(|tf| tf.args.first())
                .and_then(|a| match a {
                    GenericArgument::Type(t) => Some(classify_syn_type(t, 0)),
                    _ => None,
                })
                .unwrap_or(LocalType::OpaqueExternal),
            "unwrap" | "expect" | "ok" | "unwrap_or_default" | "unwrap_or" | "unwrap_or_else"
            | "clone" => self.infer_expr_type(&mc.receiver),
            _ => LocalType::OpaqueExternal,
        }
    }
}

impl<'ast> Visit<'ast> for PostTruncateVisitor<'_, 'ast> {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let saved_vars = self.vars.clone();
        let saved_reads = self.read_before.clone();
        visit::visit_expr_closure(self, node);
        self.vars = saved_vars;
        self.read_before = saved_reads;
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let saved_vars = self.vars.clone();
        let saved_reads = self.read_before.clone();
        for (idx, stmt) in node.stmts.iter().enumerate() {
            self.after_stack
                .push(node.stmts.get(idx + 1..).unwrap_or(&[]));
            self.visit_stmt(stmt);
            let _ = self.after_stack.pop();
        }
        self.vars = saved_vars;
        self.read_before = saved_reads;
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        visit::visit_local(self, node);
        if let Some(init) = &node.init {
            collect_non_mut_read_vars(&init.expr, &mut self.read_before);
            let (inferred, struct_ty) = if let Pat::Type(pt) = &node.pat {
                (classify_syn_type(&pt.ty, 0), struct_type_name(&pt.ty))
            } else {
                let st = match unwrap_expr(&init.expr) {
                    Expr::Struct(es) => es.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                (self.infer_expr_type(&init.expr), st)
            };
            record_pat_var_types(&node.pat, inferred, struct_ty, &mut self.vars);
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == "truncate" && node.args.len() == 1 {
            record_truncate_call(self, node);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn record_truncate_call(vis: &mut PostTruncateVisitor<'_, '_>, node: &syn::ExprMethodCall) {
    let line = node.method.span().start().line;
    let recv_key = receiver_key(&node.receiver);
    let is_vec = match vis.resolve_recv_type(&node.receiver, recv_key.as_deref()) {
        LocalType::Vec => true,
        LocalType::String | LocalType::Other => false,
        LocalType::OpaqueExternal => {
            if let Some(scip_idx) = vis.ctx.scip {
                scip::resolve_scip_truncate_receiver(
                    scip_idx,
                    vis.ctx.rel_path,
                    line,
                    recv_key.as_deref(),
                ) == ScipTruncateType::Vec
            } else {
                vis.skipped.insert(format!(
                    "SIG-POST-TRUNCATE-001:{}:{line}:unresolved_receiver_without_scip",
                    vis.ctx.rel_path
                ));
                false
            }
        }
    };
    if !is_vec {
        return;
    }
    let is_display_cap = !vis.fn_returns_vec
        && recv_key.as_deref().is_some_and(|k| {
            vis.read_before.contains(k) && !var_in_later_branch_cond(k, &vis.after_stack)
        });
    if !is_display_cap {
        let sym = recv_key.unwrap_or_else(|| "<expr>".to_owned());
        vis.findings.push(SignalFinding {
            rule_id: "SIG-POST-TRUNCATE-001".to_owned(),
            file: vis.ctx.rel_path.to_owned(),
            line,
            detail: format!("{sym}.truncate()"),
            message: format!("non-string Vec `{sym}` truncated via `.truncate(...)`"),
        });
    }
}

fn collect_non_mut_read_vars(expr: &Expr, out: &mut BTreeSet<String>) {
    struct ReadVarVisitor<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for ReadVarVisitor<'_> {
        fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
            if node.mutability.is_none() {
                visit::visit_expr_reference(self, node);
            }
        }
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(id) = node.path.get_ident() {
                self.0.insert(id.to_string());
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let Some(key) = field_key(node) {
                self.0.insert(key);
            }
            visit::visit_expr_field(self, node);
        }
    }
    ReadVarVisitor(out).visit_expr(expr);
}

fn var_in_later_branch_cond(var: &str, after_blocks: &[&[Stmt]]) -> bool {
    struct CondVarVisitor<'a> {
        target: &'a str,
        in_cond: bool,
        found: bool,
    }
    impl CondVarVisitor<'_> {
        fn visit_cond(&mut self, expr: &Expr) {
            let prev = self.in_cond;
            self.in_cond = true;
            self.visit_expr(expr);
            self.in_cond = prev;
        }
    }
    impl<'ast> Visit<'ast> for CondVarVisitor<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if self.in_cond && node.path.is_ident(self.target) {
                self.found = true;
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if self.in_cond && field_key(node).as_deref() == Some(self.target) {
                self.found = true;
            }
            visit::visit_expr_field(self, node);
        }
        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            self.visit_cond(&node.cond);
            visit::visit_expr_if(self, node);
        }
        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            self.visit_cond(&node.cond);
            visit::visit_expr_while(self, node);
        }
        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            self.visit_cond(&node.expr);
            visit::visit_expr_match(self, node);
        }
    }
    let mut visitor = CondVarVisitor {
        target: var,
        in_cond: false,
        found: false,
    };
    after_blocks.iter().flat_map(|b| b.iter()).any(|stmt| {
        visitor.visit_stmt(stmt);
        visitor.found
    })
}

fn record_pat_var_types(
    pat: &Pat,
    ty: LocalType,
    struct_ty: Option<String>,
    vars: &mut BTreeMap<String, (LocalType, Option<String>)>,
) {
    match pat {
        Pat::Ident(pi) => {
            vars.insert(pi.ident.to_string(), (ty, struct_ty));
        }
        Pat::Type(pt) => record_pat_var_types(&pt.pat, ty, struct_ty, vars),
        _ => {}
    }
}

fn field_key(ef: &syn::ExprField) -> Option<String> {
    let syn::Member::Named(id) = &ef.member else {
        return None;
    };
    let Expr::Path(p) = unwrap_expr(&ef.base) else {
        return None;
    };
    p.path.get_ident().map(|base| format!("{base}.{id}"))
}

fn receiver_key(raw: &Expr) -> Option<String> {
    match unwrap_expr(raw) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Field(ef) => field_key(ef),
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

fn unwrap_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Reference(r) => ty = &r.elem,
            _ => return ty,
        }
    }
}

fn struct_type_name(ty: &Type) -> Option<String> {
    let Type::Path(tp) = unwrap_type(ty) else {
        return None;
    };
    tp.path.segments.last().map(|s| s.ident.to_string())
}

pub(super) fn classify_syn_type(ty: &Type, depth: usize) -> LocalType {
    if depth > 8 {
        return LocalType::Other;
    }
    let Type::Path(tp) = unwrap_type(ty) else {
        return LocalType::Other;
    };
    let Some(last) = tp.path.segments.last() else {
        return LocalType::Other;
    };
    match last.ident.to_string().as_str() {
        "Vec" => LocalType::Vec,
        "String" => LocalType::String,
        "Result" | "Option" | "Box" | "Arc" | "Rc" => {
            if let PathArguments::AngleBracketed(ab) = &last.arguments
                && let Some(GenericArgument::Type(inner)) = ab.args.first()
            {
                classify_syn_type(inner, depth + 1)
            } else {
                LocalType::Other
            }
        }
        _ => LocalType::Other,
    }
}
