mod predicates;
mod scopes;
mod visitor;

use std::collections::BTreeMap;

use syn::visit::Visit;
use syn::{Block, ImplItem, Item, TraitItem};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;
use predicates::{inspect_test_items_for_vacuous_asserts, sig_takes_hasher};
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
    walk_prod_items(rel_path, &ast.items, false, findings);
    inspect_test_items_for_vacuous_asserts(rel_path, &ast.items, findings);
}

pub(super) fn inspect_test_file_vacuous_asserts(
    rel_path: &str,
    ast: &syn::File,
    findings: &mut Vec<SignalFinding>,
) {
    inspect_test_items_for_vacuous_asserts(rel_path, &ast.items, findings);
}

fn walk_prod_items(rel: &str, items: &[Item], in_hash: bool, out: &mut Vec<SignalFinding>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_prod_items(rel, inner, in_hash, out);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let name = f.sig.ident.to_string();
                let hashes_input = in_hash || name == "hash" || sig_takes_hasher(&f.sig);
                inspect_prod_fn(rel, &name, hashes_input, &f.block, out);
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
                        inspect_prod_fn(rel, &name, hashes_input, &f.block, out);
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
                        inspect_prod_fn(rel, &name, hashes_input, blk, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_fn(
    rel_path: &str,
    fn_name: &str,
    is_hash_fn: bool,
    block: &Block,
    findings: &mut Vec<SignalFinding>,
) {
    let mut visitor = ProdSurvVisitor {
        rel_path,
        fn_name,
        is_hash_fn,
        scopes: SurvScopes::default(),
        bench_bool_calls: BTreeMap::new(),
        error_depth: 0,
        findings,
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
                    rel_path,
                    line,
                    format!("{fn_name}->{callee}"),
                    msg,
                );
            }
        }
    }
}
