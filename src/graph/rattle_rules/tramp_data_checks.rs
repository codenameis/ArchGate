use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, File, ImplItem, Item, Type};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::{DiagMeta, RattleWorkspaceFacts, file_mod_stem, push_diag};

#[derive(Default)]
pub(in crate::graph::rattle_rules) struct TrampFacts {
    edges_by_fn: BTreeMap<String, Vec<TrampEdge>>,
    fn_params: BTreeMap<String, Vec<String>>,
    fn_keys_by_short: BTreeMap<String, Option<String>>,
    pub(super) call_sites: BTreeMap<String, usize>,
}

struct TrampEdge {
    param: String,
    callee: String,
    caller_mod: String,
    caller_owner: Option<String>,
    arg_idx: usize,
    is_method_call: bool,
    is_self_receiver: bool,
    file: String,
    line: usize,
}

pub(super) fn collect_tramp_and_call_facts(
    rel_path: &str,
    ast: &File,
    facts: &mut RattleWorkspaceFacts,
) {
    let mod_stem = file_mod_stem(rel_path);
    walk_items(rel_path, &mod_stem, &ast.items, facts);
}

fn walk_items(rel_path: &str, mod_stem: &str, items: &[Item], facts: &mut RattleWorkspaceFacts) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let sub_mod = format!("{mod_stem}::{}", m.ident);
                    walk_items(rel_path, &sub_mod, inner, facts);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let short = f.sig.ident.to_string();
                let key = format!("{mod_stem}::{short}");
                register_short_key(&mut facts.tramp.fn_keys_by_short, &short, &key);
                inspect_fn_passthrough(
                    &TrampFnCtx {
                        rel_path,
                        mod_stem,
                        owner_type: None,
                        fn_key: &key,
                        sig: &f.sig,
                        block: &f.block,
                    },
                    &mut facts.tramp,
                );
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let ty_name = match &*imp.self_ty {
                    Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let short = f.sig.ident.to_string();
                        let key = ty_name.as_deref().map_or_else(
                            || format!("{mod_stem}::{short}"),
                            |t| format!("{mod_stem}::{t}::{short}"),
                        );
                        register_short_key(&mut facts.tramp.fn_keys_by_short, &short, &key);
                        inspect_fn_passthrough(
                            &TrampFnCtx {
                                rel_path,
                                mod_stem,
                                owner_type: ty_name.as_deref(),
                                fn_key: &key,
                                sig: &f.sig,
                                block: &f.block,
                            },
                            &mut facts.tramp,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn register_short_key(map: &mut BTreeMap<String, Option<String>>, short: &str, key: &str) {
    match map.get(short) {
        None => {
            map.insert(short.to_owned(), Some(key.to_owned()));
        }
        Some(Some(existing)) if existing != key => {
            map.insert(short.to_owned(), None);
        }
        _ => {}
    }
}

struct TrampFnCtx<'a> {
    rel_path: &'a str,
    mod_stem: &'a str,
    owner_type: Option<&'a str>,
    fn_key: &'a str,
    sig: &'a syn::Signature,
    block: &'a Block,
}

fn inspect_fn_passthrough(ctx: &TrampFnCtx<'_>, tramp: &mut TrampFacts) {
    let mut all_params = Vec::new();
    let mut tracked_params = BTreeSet::new();
    for arg in &ctx.sig.inputs {
        let syn::FnArg::Typed(pt) = arg else {
            continue;
        };
        let name = if let syn::Pat::Ident(pi) = &*pt.pat {
            pi.ident.to_string()
        } else {
            all_params.push(String::new());
            continue;
        };
        all_params.push(name.clone());
        if !is_exempt_tramp_param_type(&pt.ty) {
            tracked_params.insert(name);
        }
    }
    tramp.fn_params.insert(ctx.fn_key.to_owned(), all_params);
    let mut visitor = BodyUsageVisitor {
        params: tracked_params,
        consumed_params: BTreeSet::new(),
        forwarded: Vec::new(),
        seen_calls: Vec::new(),
    };
    visitor.visit_block(ctx.block);
    for callee in visitor.seen_calls {
        *tramp.call_sites.entry(callee).or_insert(0) += 1;
    }
    let mut edges = Vec::new();
    for fwd in visitor.forwarded {
        if !visitor.consumed_params.contains(&fwd.param) {
            edges.push(TrampEdge {
                param: fwd.param,
                callee: fwd.callee,
                caller_mod: ctx.mod_stem.to_owned(),
                caller_owner: ctx.owner_type.map(str::to_owned),
                arg_idx: fwd.arg_idx,
                is_method_call: fwd.is_method_call,
                is_self_receiver: fwd.is_self_receiver,
                file: ctx.rel_path.to_owned(),
                line: fwd.line,
            });
        }
    }
    if !edges.is_empty() {
        tramp.edges_by_fn.insert(ctx.fn_key.to_owned(), edges);
    }
}

pub(super) fn emit_tramp_data_diagnostics(
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    out: &mut Vec<RattleDiagnostic>,
) {
    let max_depth = cfg.cohesion().max_tramp_pass_depth;
    for (fn_key, edges) in &facts.tramp.edges_by_fn {
        for edge in edges {
            if edge.is_method_call && resolve_callee_key(edge, &facts.tramp).is_none() {
                continue;
            }
            let mut visited = BTreeSet::new();
            visited.insert(fn_key.clone());
            let hops = measure_hops(edge, &facts.tramp, &mut visited, 1);
            if hops > max_depth {
                let short_fn = fn_key.rsplit("::").next().unwrap_or(fn_key);
                push_diag(
                    out,
                    DiagMeta {
                        rule_id: "RG-COH-005",
                        exit_code: RattleExitCode::ArchOrAntipattern.code(),
                        file: &edge.file,
                        line: edge.line,
                        col: 1,
                    },
                    format!(
                        "tramp data '{}' passed unused across {hops} hops starting at '{short_fn}' (max={max_depth})",
                        edge.param
                    ),
                    "bundle repeated parameters into a domain struct or inject at consumer",
                );
            }
        }
    }
}

fn resolve_callee_key(edge: &TrampEdge, tramp: &TrampFacts) -> Option<String> {
    if edge.is_method_call {
        if edge.is_self_receiver
            && let Some(owner) = &edge.caller_owner
        {
            let owned_key = format!("{}::{owner}::{}", edge.caller_mod, edge.callee);
            if tramp.fn_params.contains_key(&owned_key) {
                return Some(owned_key);
            }
        }
        return None;
    }
    let local_key = format!("{}::{}", edge.caller_mod, edge.callee);
    if tramp.fn_params.contains_key(&local_key) {
        return Some(local_key);
    }
    tramp
        .fn_keys_by_short
        .get(&edge.callee)
        .and_then(Clone::clone)
}

fn measure_hops(
    edge: &TrampEdge,
    tramp: &TrampFacts,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> usize {
    if depth > 8 {
        return depth;
    }
    let Some(callee_key) = resolve_callee_key(edge, tramp) else {
        return if edge.is_method_call {
            depth.saturating_sub(1)
        } else {
            depth
        };
    };
    if visited.contains(&callee_key) {
        return depth;
    }
    let Some(target_param) = tramp
        .fn_params
        .get(&callee_key)
        .and_then(|ps| ps.get(edge.arg_idx))
        .filter(|p| !p.is_empty())
    else {
        return depth;
    };
    let Some(next_edges) = tramp.edges_by_fn.get(&callee_key) else {
        return depth;
    };
    visited.insert(callee_key.clone());
    let mut best = depth;
    for ne in next_edges {
        if ne.param == *target_param {
            let sub = measure_hops(ne, tramp, visited, depth + 1);
            best = best.max(sub);
        }
    }
    visited.remove(&callee_key);
    best
}

struct ForwardedArg {
    param: String,
    callee: String,
    arg_idx: usize,
    is_method_call: bool,
    is_self_receiver: bool,
    line: usize,
}

fn is_exempt_tramp_param_type(ty: &Type) -> bool {
    if let Type::Reference(r) = ty {
        if r.mutability.is_some() && is_output_sink_type(&r.elem) {
            return true;
        }
        return is_exempt_tramp_param_type(&r.elem);
    }
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
    {
        let name = seg.ident.to_string();
        return is_opaque_di_type_name(&name);
    }
    false
}

fn is_output_sink_type(ty: &Type) -> bool {
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
    {
        let name = seg.ident.to_string();
        return matches!(
            name.as_str(),
            "Vec" | "BTreeSet" | "BTreeMap" | "HashSet" | "HashMap" | "String"
        );
    }
    false
}

fn is_opaque_di_type_name(name: &str) -> bool {
    const CONTAINS_TOKENS: [&str; 13] = [
        "Context", "Ctx", "Config", "Cfg", "Paths", "Policy", "Options", "Opts", "Metadata",
        "Graph", "Facts", "Cancel", "Span",
    ];
    CONTAINS_TOKENS.iter().any(|tok| name.contains(tok))
        || name.ends_with("Path")
        || name.ends_with("Input")
        || name.ends_with("Lookup")
}

struct BodyUsageVisitor {
    params: BTreeSet<String>,
    consumed_params: BTreeSet<String>,
    forwarded: Vec<ForwardedArg>,
    seen_calls: Vec<String>,
}

impl BodyUsageVisitor {
    fn mark_consumed_expr(&mut self, expr: &Expr) {
        if let Expr::Reference(r) = expr {
            self.mark_consumed_expr(&r.expr);
            return;
        }
        if let Expr::Path(ep) = expr
            && ep.path.segments.len() == 1
            && let Some(seg) = ep.path.segments.first()
        {
            let name = seg.ident.to_string();
            if self.params.contains(&name) {
                self.consumed_params.insert(name);
            }
        }
    }

    fn direct_param_ident(&self, expr: &Expr) -> Option<String> {
        let inner = match expr {
            Expr::Reference(r) => &*r.expr,
            other => other,
        };
        if let Expr::Path(ep) = inner
            && ep.path.segments.len() == 1
            && let Some(seg) = ep.path.segments.first()
        {
            let name = seg.ident.to_string();
            if self.params.contains(&name) {
                return Some(name);
            }
        }
        None
    }
}

fn is_self_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Reference(r) => is_self_expr(&r.expr),
        Expr::Paren(p) => is_self_expr(&p.expr),
        Expr::Group(g) => is_self_expr(&g.expr),
        Expr::Path(ep) => ep.path.is_ident("self"),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for BodyUsageVisitor {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let callee_name = match &*node.func {
            Expr::Path(ep) => ep.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        };
        if let Some(callee) = callee_name {
            self.seen_calls.push(callee.clone());
            let line = node.func.span().start().line;
            for (idx, arg) in node.args.iter().enumerate() {
                if let Some(param) = self.direct_param_ident(arg) {
                    self.forwarded.push(ForwardedArg {
                        param,
                        callee: callee.clone(),
                        arg_idx: idx,
                        is_method_call: false,
                        is_self_receiver: false,
                        line,
                    });
                } else {
                    self.visit_expr(arg);
                }
            }
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        self.mark_consumed_expr(&node.base);
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        self.seen_calls.push(method.clone());
        self.mark_consumed_expr(&node.receiver);
        let is_self_receiver = is_self_expr(&node.receiver);
        let line = node.method.span().start().line;
        for (idx, arg) in node.args.iter().enumerate() {
            if let Some(param) = self.direct_param_ident(arg) {
                self.forwarded.push(ForwardedArg {
                    param,
                    callee: method.clone(),
                    arg_idx: idx,
                    is_method_call: true,
                    is_self_receiver,
                    line,
                });
            } else {
                self.visit_expr(arg);
            }
        }
        self.visit_expr(&node.receiver);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        for field in &node.fields {
            self.mark_consumed_expr(&field.expr);
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.mark_consumed_expr(&node.left);
        self.mark_consumed_expr(&node.right);
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        self.mark_consumed_expr(&node.expr);
        self.mark_consumed_expr(&node.index);
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        struct CaptureScan<'a> {
            params: &'a BTreeSet<String>,
            consumed: &'a mut BTreeSet<String>,
        }
        impl<'a> Visit<'a> for CaptureScan<'_> {
            fn visit_expr_path(&mut self, node: &'a syn::ExprPath) {
                if node.path.segments.len() == 1
                    && let Some(seg) = node.path.segments.first()
                {
                    let name = seg.ident.to_string();
                    if self.params.contains(&name) {
                        self.consumed.insert(name);
                    }
                }
            }
        }
        CaptureScan {
            params: &self.params,
            consumed: &mut self.consumed_params,
        }
        .visit_expr(&node.body);
        visit::visit_expr_closure(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        self.mark_consumed_expr(&node.left);
        self.mark_consumed_expr(&node.right);
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.mark_consumed_expr(&node.cond);
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.mark_consumed_expr(&node.expr);
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if let Some(expr) = &node.expr {
            self.mark_consumed_expr(expr);
        }
        visit::visit_expr_return(self, node);
    }
}
