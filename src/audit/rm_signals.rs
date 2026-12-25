mod scopes;
mod utf8_scan;
mod visitor;

use std::collections::BTreeMap;

use syn::visit::Visit;
use syn::{Block, FnArg, ImplItem, Item, Pat, Type};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use scopes::RmSets;
pub(super) use scopes::peel_pat_ref_type;
use utf8_scan::AstScan;
pub(super) use utf8_scan::{
    block_always_diverges, collect_assign_lhs_paths, collect_cond_let_idents, collect_pat_idents,
    is_compound_assign_op, pair_rest_index,
};
use visitor::FnRmVisitor;

use super::hygiene_rules::{collect_string_fields, is_string_type};
use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;

pub(super) fn inspect_rm_signals(
    rel_path: &str,
    ast: &syn::File,
    findings: &mut Vec<SignalFinding>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let str_fields = collect_string_fields(&ast.items);
    walk_items(rel_path, &ast.items, &str_fields, findings);
}

fn walk_items(
    rel_path: &str,
    items: &[Item],
    str_fields: &BTreeMap<(String, String), bool>,
    findings: &mut Vec<SignalFinding>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_items(rel_path, inner, str_fields, findings);
                }
            }
            Item::Static(s) if !attrs_have_cfg_test(&s.attrs) => {
                if AstScan::type_has(&s.ty, &["Mutex", "RwLock"]) {
                    let msg = format!(
                        "global static `{}` holds Mutex/RwLock; prefer injected owned state or arena",
                        s.ident
                    );
                    push_sig(
                        findings,
                        "SIG-GLOBAL-MUT-001",
                        rel_path,
                        s.ident.span().start().line,
                        s.ident.to_string(),
                        msg,
                    );
                }
                FnRmVisitor {
                    rel_path,
                    owner: None,
                    str_fields,
                    sets: RmSets::default(),
                    findings,
                }
                .visit_expr(&s.expr);
            }
            Item::Fn(f) if is_prod_fn(&f.attrs) => {
                inspect_fn(
                    &RmFnInput {
                        rel_path,
                        owner: None,
                        sig: &f.sig,
                        block: &f.block,
                    },
                    str_fields,
                    findings,
                );
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match &*imp.self_ty {
                    Type::Reference(r) => match &*r.elem {
                        Type::Path(tp) => tp
                            .path
                            .segments
                            .last()
                            .map_or_else(String::new, |s| s.ident.to_string()),
                        _ => String::new(),
                    },
                    Type::Path(tp) => tp
                        .path
                        .segments
                        .last()
                        .map_or_else(String::new, |s| s.ident.to_string()),
                    _ => String::new(),
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && is_prod_fn(&f.attrs)
                    {
                        inspect_fn(
                            &RmFnInput {
                                rel_path,
                                owner: Some(&owner),
                                sig: &f.sig,
                                block: &f.block,
                            },
                            str_fields,
                            findings,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_prod_fn(attrs: &[syn::Attribute]) -> bool {
    !attrs_have_cfg_test(attrs) && !attrs.iter().any(is_test_fn_attr)
}

struct RmFnInput<'a> {
    rel_path: &'a str,
    owner: Option<&'a str>,
    sig: &'a syn::Signature,
    block: &'a Block,
}

fn inspect_fn(
    input: &RmFnInput<'_>,
    str_fields: &BTreeMap<(String, String), bool>,
    findings: &mut Vec<SignalFinding>,
) {
    let RmFnInput {
        rel_path,
        owner,
        sig,
        block,
    } = *input;
    let mut sets = RmSets::default();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && let Pat::Ident(pi) = &*pt.pat
        {
            let name = pi.ident.to_string();
            if is_string_type(&pt.ty) {
                sets.string_vars.insert(name.clone());
            }
            if AstScan::type_has(&pt.ty, &["Fn", "FnMut", "FnOnce", "Callback"]) {
                sets.closure_params.insert(name);
            }
        }
    }
    FnRmVisitor {
        rel_path,
        owner,
        str_fields,
        sets,
        findings,
    }
    .visit_block(block);
}
