use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{Attribute, Block, Expr, File, ImplItem, Item, Stmt, TraitItem, Type, Visibility};

use crate::policy::{HelperShatteringMetric, RuleViolation};

use super::normalize::{
    attr_path_string, attrs_have_cfg_not_test, attrs_have_cfg_test,
    attrs_mention_cfg_test_anywhere, for_each_effective_meta, is_test_fn_attr,
    token_stream_mentions_test,
};
use super::walk::{AstNode, impl_item_attrs, item_attrs, trait_item_attrs, walk_block, walk_expr};

type FnKey = (Option<String>, String);

#[must_use]
pub fn check_prod_test_cheating(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    for item in &file.items {
        check_prod_item(item, &mut violations);
    }
    violations
}

fn check_prod_attrs(attrs: &[Attribute], line: usize, violations: &mut Vec<RuleViolation>) {
    if has_mutants_skip(attrs) {
        violations.push(RuleViolation {
            rule_id: "SCOPE-002".to_owned(),
            line,
            message: "#[mutants::skip] in production code is forbidden".to_owned(),
            subkind: "mutants_skip".to_owned(),
        });
    }
    if attrs_have_cfg_not_test(attrs) {
        violations.push(RuleViolation {
            rule_id: "SCOPE-002".to_owned(),
            line,
            message: "#[cfg(not(test))] in production code is forbidden".to_owned(),
            subkind: "cfg_not_test".to_owned(),
        });
    }
}

fn check_prod_item(item: &Item, violations: &mut Vec<RuleViolation>) {
    let attrs = item_attrs(item).unwrap_or(&[]);
    check_prod_attrs(attrs, item.span().start().line, violations);
    match item {
        Item::Mod(m) => {
            if attrs_have_cfg_test(&m.attrs) {
                return;
            }
            if let Some((_, items)) = &m.content {
                for child in items {
                    check_prod_item(child, violations);
                }
            }
        }
        Item::Fn(f) if !f.attrs.iter().any(is_test_fn_attr) && !attrs_have_cfg_test(&f.attrs) => {
            check_prod_block(&f.block, violations);
        }
        Item::Const(c) if !attrs_have_cfg_test(&c.attrs) => check_prod_expr(&c.expr, violations),
        Item::Static(s) if !attrs_have_cfg_test(&s.attrs) => check_prod_expr(&s.expr, violations),
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            check_prod_impl_items(&imp.items, violations);
        }
        Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
            check_prod_trait_items(&tr.items, violations);
        }
        _ => {}
    }
}

fn check_prod_impl_items(items: &[ImplItem], violations: &mut Vec<RuleViolation>) {
    for ii in items {
        let line = ii.span().start().line;
        let attrs = impl_item_attrs(ii).unwrap_or(&[]);
        check_prod_attrs(attrs, line, violations);
        let is_test_attr = matches!(ii, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if is_test_attr || attrs_have_cfg_test(attrs) {
            violations.push(RuleViolation {
                rule_id: "SCOPE-002".to_owned(),
                line,
                message: "#[cfg(test)] on impl item in production code is forbidden".to_owned(),
                subkind: "cfg_test_in_prod".to_owned(),
            });
            continue;
        }
        match ii {
            ImplItem::Fn(f) => check_prod_block(&f.block, violations),
            ImplItem::Const(c) => check_prod_expr(&c.expr, violations),
            _ => {}
        }
    }
}

fn check_prod_trait_items(items: &[TraitItem], violations: &mut Vec<RuleViolation>) {
    for ti in items {
        let line = ti.span().start().line;
        let attrs = trait_item_attrs(ti).unwrap_or(&[]);
        check_prod_attrs(attrs, line, violations);
        let is_test_attr = matches!(ti, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if is_test_attr || attrs_have_cfg_test(attrs) {
            violations.push(RuleViolation {
                rule_id: "SCOPE-002".to_owned(),
                line,
                message: "#[cfg(test)] on trait item in production code is forbidden".to_owned(),
                subkind: "cfg_test_in_prod".to_owned(),
            });
            continue;
        }
        match ti {
            TraitItem::Fn(f) => {
                if let Some(block) = &f.default {
                    check_prod_block(block, violations);
                }
            }
            TraitItem::Const(c) => {
                if let Some((_, expr)) = &c.default {
                    check_prod_expr(expr, violations);
                }
            }
            _ => {}
        }
    }
}

fn check_prod_block(block: &Block, violations: &mut Vec<RuleViolation>) {
    walk_block(block, |node| check_prod_node(node, violations));
}

fn check_prod_expr(expr: &Expr, violations: &mut Vec<RuleViolation>) {
    walk_expr(expr, |node| check_prod_node(node, violations));
}

fn check_prod_node(node: &AstNode<'_>, violations: &mut Vec<RuleViolation>) {
    match node {
        AstNode::Attrs(attrs) => {
            if attrs_mention_cfg_test_anywhere(attrs) {
                let line = attrs.first().map_or(1, |a| a.span().start().line);
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line,
                    message: "#[cfg(...test...)] inside production function body is forbidden"
                        .to_owned(),
                    subkind: "cfg_test_in_prod".to_owned(),
                });
            }
            if has_mutants_skip(attrs) {
                let line = attrs.first().map_or(1, |a| a.span().start().line);
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line,
                    message: "#[mutants::skip] inside production function is forbidden".to_owned(),
                    subkind: "mutants_skip".to_owned(),
                });
            }
        }
        AstNode::Macro(mac) => {
            if mac.path.segments.last().is_some_and(|s| s.ident == "cfg")
                && token_stream_mentions_test(&mac.tokens)
            {
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line: mac.span().start().line,
                    message: "cfg!(...test...) in production code is forbidden".to_owned(),
                    subkind: "cfg_macro_test".to_owned(),
                });
            }
        }
        AstNode::Expr(_) => {}
    }
}

fn has_mutants_skip(attrs: &[Attribute]) -> bool {
    let mut found = false;
    for_each_effective_meta(attrs, |_, _, meta| {
        let p = attr_path_string(meta.path());
        if p == "mutants::skip" || p.ends_with("::mutants::skip") {
            found = true;
        }
    });
    found
}

#[must_use]
pub fn analyze_helper_shattering(file: &File) -> Vec<HelperShatteringMetric> {
    let mut candidates: Vec<(FnKey, usize, usize)> = Vec::new();
    let mut calls_by_caller: BTreeMap<FnKey, Vec<FnKey>> = BTreeMap::new();
    let mut total_calls: BTreeMap<FnKey, usize> = BTreeMap::new();

    for item in &file.items {
        collect_shattering_data(
            item,
            &mut candidates,
            &mut calls_by_caller,
            &mut total_calls,
        );
    }

    let single_use: BTreeSet<FnKey> = candidates
        .iter()
        .filter(|(key, _, _)| total_calls.get(key).copied().unwrap_or(0) == 1)
        .map(|(key, _, _)| key.clone())
        .collect();

    let mut caller_of: BTreeMap<FnKey, FnKey> = BTreeMap::new();
    let mut parent_single_counts: BTreeMap<FnKey, usize> = BTreeMap::new();
    for (caller, callees) in calls_by_caller {
        for callee in callees {
            if single_use.contains(&callee) {
                caller_of.entry(callee).or_insert_with(|| caller.clone());
                *parent_single_counts.entry(caller.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut out = Vec::new();
    for (key, body_lines, param_count) in candidates {
        if !single_use.contains(&key) {
            continue;
        }
        let parent_key = caller_of.get(&key).cloned().unwrap_or_default();
        let chained_in_parent = parent_single_counts.get(&parent_key).copied().unwrap_or(0) >= 3;
        let excessive_params = param_count >= 5;
        if chained_in_parent || excessive_params {
            out.push(HelperShatteringMetric {
                fn_name: format_fn_key(&key),
                parent_fn: format_fn_key(&parent_key),
                body_lines,
                param_count,
                chained_in_parent,
                excessive_params,
            });
        }
    }
    out
}

fn format_fn_key(key: &FnKey) -> String {
    key.0
        .as_ref()
        .map_or_else(|| key.1.clone(), |owner| format!("{owner}::{}", key.1))
}

fn owner_type_name(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Anonymous".to_owned(), |s| s.ident.to_string()),
        Type::Reference(tr) => owner_type_name(&tr.elem),
        _ => "Anonymous".to_owned(),
    }
}

fn collect_shattering_data(
    item: &Item,
    candidates: &mut Vec<(FnKey, usize, usize)>,
    calls_by_caller: &mut BTreeMap<FnKey, Vec<FnKey>>,
    total_calls: &mut BTreeMap<FnKey, usize>,
) {
    match item {
        Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
            if let Some((_, inner)) = &m.content {
                for child in inner {
                    collect_shattering_data(child, candidates, calls_by_caller, total_calls);
                }
            }
        }
        Item::Fn(f) if !f.attrs.iter().any(is_test_fn_attr) && !attrs_have_cfg_test(&f.attrs) => {
            let key = (None, f.sig.ident.to_string());
            let (callees, self_rec) = collect_fn_calls(&key, &f.block, total_calls);
            calls_by_caller
                .entry(key.clone())
                .or_default()
                .extend(callees);
            if !self_rec {
                maybe_record_candidate(None, &f.vis, &f.sig, &f.block, candidates);
            }
        }
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            let owner = owner_type_name(&imp.self_ty);
            let is_inherent = imp.trait_.is_none();
            for ii in &imp.items {
                if let ImplItem::Fn(f) = ii
                    && !f.attrs.iter().any(is_test_fn_attr)
                    && !attrs_have_cfg_test(&f.attrs)
                {
                    let key = (Some(owner.clone()), f.sig.ident.to_string());
                    let (callees, self_rec) = collect_fn_calls(&key, &f.block, total_calls);
                    calls_by_caller.entry(key).or_default().extend(callees);
                    if is_inherent && !self_rec {
                        maybe_record_candidate(Some(&owner), &f.vis, &f.sig, &f.block, candidates);
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_fn_calls(
    caller_key: &FnKey,
    block: &Block,
    total_calls: &mut BTreeMap<FnKey, usize>,
) -> (Vec<FnKey>, bool) {
    let mut callees = Vec::new();
    let mut self_recursive = false;
    walk_block(block, |node| {
        let target = match node {
            AstNode::Expr(Expr::Call(call)) => resolve_call_target(caller_key.0.as_deref(), call),
            AstNode::Expr(Expr::MethodCall(mc)) if is_self_receiver(&mc.receiver) => caller_key
                .0
                .as_ref()
                .map(|owner| (Some(owner.clone()), mc.method.to_string())),
            _ => None,
        };
        if let Some(target_key) = target {
            if &target_key == caller_key {
                self_recursive = true;
            } else {
                callees.push(target_key.clone());
                *total_calls.entry(target_key).or_insert(0) += 1;
            }
        }
    });
    (callees, self_recursive)
}

fn resolve_call_target(caller_owner: Option<&str>, call: &syn::ExprCall) -> Option<FnKey> {
    let Expr::Path(p) = &*call.func else {
        return None;
    };
    let mut parts = p.path.segments.iter();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(first), None, None) => Some((None, first.ident.to_string())),
        (Some(first), Some(second), None) => {
            let ns = first.ident.to_string();
            let fn_name = second.ident.to_string();
            if ns == "Self" {
                caller_owner.map(|owner| (Some(owner.to_owned()), fn_name))
            } else if ns == "self" {
                Some((None, fn_name))
            } else if ns.starts_with(|c: char| c.is_ascii_uppercase()) {
                Some((Some(ns), fn_name))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_self_receiver(expr: &Expr) -> bool {
    match expr {
        Expr::Path(p) => p.path.is_ident("self"),
        Expr::Reference(r) => is_self_receiver(&r.expr),
        Expr::Paren(p) => is_self_receiver(&p.expr),
        Expr::Group(g) => is_self_receiver(&g.expr),
        Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Deref(_),
            expr: inner,
            ..
        }) => is_self_receiver(inner),
        _ => false,
    }
}

fn maybe_record_candidate(
    owner: Option<&str>,
    vis: &Visibility,
    sig: &syn::Signature,
    block: &Block,
    candidates: &mut Vec<(FnKey, usize, usize)>,
) {
    if !matches!(vis, Visibility::Inherited) {
        return;
    }
    let start_line = block.brace_token.span.open().start().line;
    let end_line = block.brace_token.span.close().end().line;
    let body_lines = end_line.saturating_sub(start_line) + 1;
    if body_lines <= 6 && !is_simple_getter_or_ctor(block, sig.inputs.len(), body_lines) {
        let param_count = sig
            .inputs
            .iter()
            .filter(|arg| matches!(arg, syn::FnArg::Typed(_)))
            .count();
        let key = (owner.map(str::to_owned), sig.ident.to_string());
        candidates.push((key, body_lines, param_count));
    }
}

fn is_simple_getter_or_ctor(block: &Block, input_count: usize, body_lines: usize) -> bool {
    if body_lines > 3 || block.stmts.len() > 1 {
        return false;
    }
    let Some(stmt) = block.stmts.first() else {
        return false;
    };
    let expr = match stmt {
        Stmt::Expr(e, None) => e,
        Stmt::Expr(Expr::Return(syn::ExprReturn { expr: Some(e), .. }), _) => e.as_ref(),
        _ => return false,
    };
    let is_struct_lit = matches!(expr, Expr::Struct(_));
    let is_field_access = match expr {
        Expr::Field(_) | Expr::Reference(_) => true,
        Expr::MethodCall(mc) => {
            matches!(mc.receiver.as_ref(), Expr::Field(_)) && mc.args.is_empty()
        }
        _ => false,
    };
    is_struct_lit || (is_field_access && input_count <= 1)
}
