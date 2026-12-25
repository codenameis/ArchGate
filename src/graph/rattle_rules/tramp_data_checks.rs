use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, File, ImplItem, Item};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::{DiagMeta, RattleWorkspaceFacts, push_diag};

#[derive(Default)]
pub(in crate::graph::rattle_rules) struct TrampFacts {
    edges_by_fn: BTreeMap<String, Vec<TrampEdge>>,
    pub(super) call_sites: BTreeMap<String, usize>,
}

struct TrampEdge {
    param: String,
    callee: String,
    file: String,
    line: usize,
}

pub(super) fn collect_tramp_and_call_facts(
    rel_path: &str,
    ast: &File,
    facts: &mut RattleWorkspaceFacts,
) {
    walk_items(rel_path, &ast.items, facts);
}

fn walk_items(rel_path: &str, items: &[Item], facts: &mut RattleWorkspaceFacts) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_items(rel_path, inner, facts);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let key = f.sig.ident.to_string();
                inspect_fn_passthrough(rel_path, &key, &f.sig, &f.block, &mut facts.tramp);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let ty_name = match &*imp.self_ty {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let key = ty_name.as_deref().map_or_else(
                            || f.sig.ident.to_string(),
                            |t| format!("{t}::{}", f.sig.ident),
                        );
                        inspect_fn_passthrough(rel_path, &key, &f.sig, &f.block, &mut facts.tramp);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_fn_passthrough(
    rel_path: &str,
    fn_key: &str,
    sig: &syn::Signature,
    block: &Block,
    tramp: &mut TrampFacts,
) {
    let params: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) => match &*pt.pat {
                syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    let mut visitor = BodyUsageVisitor {
        params: params.iter().cloned().collect(),
        consumed_params: BTreeSet::new(),
        forwarded: Vec::new(),
        seen_calls: Vec::new(),
    };
    visitor.visit_block(block);
    for callee in visitor.seen_calls {
        *tramp.call_sites.entry(callee).or_insert(0) += 1;
    }
    let mut edges = Vec::new();
    for (param, callee, _arg_idx, line) in visitor.forwarded {
        if !visitor.consumed_params.contains(&param) {
            edges.push(TrampEdge {
                param,
                callee,
                file: rel_path.to_owned(),
                line,
            });
        }
    }
    if !edges.is_empty() {
        tramp.edges_by_fn.insert(fn_key.to_owned(), edges);
    }
}

struct BodyUsageVisitor {
    params: BTreeSet<String>,
    consumed_params: BTreeSet<String>,
    forwarded: Vec<(String, String, usize, usize)>,
    seen_calls: Vec<String>,
}

impl BodyUsageVisitor {
    fn mark_consumed_expr(&mut self, expr: &Expr) {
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
                    self.forwarded.push((param, callee.clone(), idx, line));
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
        self.mark_consumed_expr(&node.receiver);
        visit::visit_expr_method_call(self, node);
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

pub(super) fn emit_tramp_data_diagnostics(
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    out: &mut Vec<RattleDiagnostic>,
) {
    let max_depth = cfg.cohesion().max_tramp_pass_depth;
    for (fn_key, edges) in &facts.tramp.edges_by_fn {
        for edge in edges {
            let mut visited = BTreeSet::new();
            visited.insert(fn_key.clone());
            let hops = measure_hops(&edge.callee, &facts.tramp.edges_by_fn, &mut visited, 1);
            if hops > max_depth {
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
                        "tramp data '{}' passed unused across {hops} hops starting at '{fn_key}' (max={max_depth})",
                        edge.param
                    ),
                    "bundle repeated parameters into a domain struct or inject at consumer",
                );
            }
        }
    }
}

fn measure_hops(
    callee: &str,
    edges_by_fn: &BTreeMap<String, Vec<TrampEdge>>,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> usize {
    if depth > 8 || visited.contains(callee) {
        return depth;
    }
    let Some(next_edges) = edges_by_fn.get(callee) else {
        return depth;
    };
    visited.insert(callee.to_owned());
    let mut best = depth;
    for ne in next_edges {
        let sub = measure_hops(&ne.callee, edges_by_fn, visited, depth + 1);
        best = best.max(sub);
    }
    visited.remove(callee);
    best
}
