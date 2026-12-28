mod predicates;
mod scopes;
mod visitor;

use std::collections::BTreeMap;

use syn::visit::Visit;
use syn::{Block, ImplItem, Item, TraitItem};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;
use predicates::{
    collect_sig_int_params, eval_const_numeric, inspect_test_items_for_vacuous_asserts,
    sig_takes_hasher,
};
use scopes::SurvScopes;
use visitor::ProdSurvVisitor;

pub(super) fn inspect_survivability_signals(
    rel_path: &str,
    ast: &syn::File,
    findings: &mut Vec<SignalFinding>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        inspect_test_items_for_vacuous_asserts(rel_path, &ast.items, findings);
        return;
    }
    let raw_consts = collect_scope_numeric_consts(&ast.items);
    let file_consts = finite_consts_view(&raw_consts);
    let mut ctx = SurvWalkCtx {
        rel_path,
        file_consts: &file_consts,
        findings,
    };
    walk_prod_items(&mut ctx, &ast.items, false);
    inspect_test_items_for_vacuous_asserts(rel_path, &ast.items, findings);
}

struct SurvWalkCtx<'a> {
    rel_path: &'a str,
    file_consts: &'a BTreeMap<String, f64>,
    findings: &'a mut Vec<SignalFinding>,
}

fn collect_scope_numeric_consts(items: &[Item]) -> BTreeMap<String, Option<f64>> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut decls: Vec<(String, &syn::Expr)> = Vec::new();
    for item in items {
        match item {
            Item::Const(c) if !attrs_have_cfg_test(&c.attrs) => {
                let key = c.ident.to_string();
                *counts.entry(key.clone()).or_insert(0) += 1;
                decls.push((key, &c.expr));
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match &*imp.self_ty {
                    syn::Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                if let Some(owner_name) = owner {
                    for ii in &imp.items {
                        if let syn::ImplItem::Const(c) = ii
                            && !attrs_have_cfg_test(&c.attrs)
                        {
                            let key = format!("{owner_name}::{}", c.ident);
                            *counts.entry(key.clone()).or_insert(0) += 1;
                            decls.push((key, &c.expr));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut raw: BTreeMap<String, Option<f64>> = BTreeMap::new();
    for (key, &count) in &counts {
        if count > 1 {
            raw.insert(key.clone(), None);
        }
    }
    let mut finite = finite_consts_view(&raw);
    for _ in 0..2 {
        for (key, expr) in &decls {
            if counts.get(key).copied().unwrap_or(0) != 1 {
                continue;
            }
            if let Some(val) = eval_const_numeric(expr, &finite, None, 0) {
                raw.insert(key.clone(), Some(val));
                finite.insert(key.clone(), val);
            } else {
                raw.insert(key.clone(), None);
                finite.remove(key);
            }
        }
    }
    raw
}

fn finite_consts_view(raw: &BTreeMap<String, Option<f64>>) -> BTreeMap<String, f64> {
    raw.iter()
        .filter_map(|(k, v)| v.map(|f| (k.clone(), f)))
        .collect()
}

pub(super) fn inspect_test_file_vacuous_asserts(
    rel_path: &str,
    ast: &syn::File,
    findings: &mut Vec<SignalFinding>,
) {
    inspect_test_items_for_vacuous_asserts(rel_path, &ast.items, findings);
}

fn walk_prod_items(ctx: &mut SurvWalkCtx<'_>, items: &[Item], in_hash: bool) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let mod_raw = collect_scope_numeric_consts(inner);
                    let mod_finite = finite_consts_view(&mod_raw);
                    let mut child_ctx = SurvWalkCtx {
                        rel_path: ctx.rel_path,
                        file_consts: &mod_finite,
                        findings: ctx.findings,
                    };
                    walk_prod_items(&mut child_ctx, inner, in_hash);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let name = f.sig.ident.to_string();
                let hashes_input = in_hash || name == "hash" || sig_takes_hasher(&f.sig);
                inspect_prod_fn(ctx, &name, hashes_input, &f.sig, &f.block);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let hash_tr = imp
                    .trait_
                    .as_ref()
                    .is_some_and(|(_, p, _)| p.segments.last().is_some_and(|s| s.ident == "Hash"));
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let name = f.sig.ident.to_string();
                        let hashes_input = hash_tr || name == "hash" || sig_takes_hasher(&f.sig);
                        inspect_prod_fn(ctx, &name, hashes_input, &f.sig, &f.block);
                    }
                }
            }
            Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(f) = ti
                        && !attrs_have_cfg_test(&f.attrs)
                        && let Some(blk) = &f.default
                    {
                        let name = f.sig.ident.to_string();
                        let hashes_input = name == "hash" || sig_takes_hasher(&f.sig);
                        inspect_prod_fn(ctx, &name, hashes_input, &f.sig, blk);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_fn(
    ctx: &mut SurvWalkCtx<'_>,
    fn_name: &str,
    is_hash_fn: bool,
    sig: &syn::Signature,
    block: &Block,
) {
    let mut scopes = SurvScopes::default();
    collect_sig_int_params(sig, &mut scopes.int_locals);
    let mut param_ids = Vec::new();
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg {
            super::rm_signals::collect_pat_idents(&pt.pat, &mut param_ids);
        }
    }
    scopes.bound_locals.extend(param_ids);
    let mut visitor = ProdSurvVisitor {
        rel_path: ctx.rel_path,
        fn_name,
        is_hash_fn,
        file_consts: ctx.file_consts,
        scopes,
        bench_bool_calls: BTreeMap::new(),
        error_depth: 0,
        findings: ctx.findings,
    };
    visitor.visit_block(block);
    if fn_name.starts_with("bench_") {
        for (callee, bool_lits) in visitor.bench_bool_calls {
            if bool_lits.contains(&true) && bool_lits.contains(&false) {
                let line = block.brace_token.span.open().start().line;
                let msg = format!(
                    "benchmark `{fn_name}` passes divergent bools to `{callee}` across calls"
                );
                push_sig(
                    visitor.findings,
                    "SIG-FAKE-PERF-002",
                    ctx.rel_path,
                    line,
                    format!("{fn_name}->{callee}"),
                    msg,
                );
            }
        }
    }
}
