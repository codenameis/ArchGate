use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{Attribute, Block, Expr, File, ImplItem, Item, Stmt, TraitItem, Visibility};

use crate::policy::{HelperShatteringMetric, RuleViolation};

use super::normalize::{
    attr_path_string, attrs_have_cfg_not_test, attrs_have_cfg_test,
    attrs_mention_cfg_test_anywhere, is_test_fn_attr, token_stream_mentions_test,
};
use super::walk::{AstNode, item_attrs, walk_block};

#[must_use]
pub fn check_prod_test_cheating(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    for item in &file.items {
        check_prod_item(item, &mut violations);
    }
    violations
}

fn check_prod_item(item: &Item, violations: &mut Vec<RuleViolation>) {
    let attrs = item_attrs(item).unwrap_or(&[]);
    if has_mutants_skip(attrs) {
        violations.push(RuleViolation {
            rule_id: "SCOPE-002".to_owned(),
            line: item.span().start().line,
            message: "#[mutants::skip] in production code is forbidden".to_owned(),
        });
    }
    if attrs_have_cfg_not_test(attrs) {
        violations.push(RuleViolation {
            rule_id: "SCOPE-002".to_owned(),
            line: item.span().start().line,
            message: "#[cfg(not(test))] in production code is forbidden".to_owned(),
        });
    }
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
        Item::Fn(f) => {
            if !f.attrs.iter().any(is_test_fn_attr) && !attrs_have_cfg_test(&f.attrs) {
                check_prod_block(&f.block, violations);
            }
        }
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            for ii in &imp.items {
                if let ImplItem::Fn(f) = ii
                    && !f.attrs.iter().any(is_test_fn_attr)
                    && !attrs_have_cfg_test(&f.attrs)
                {
                    check_prod_block(&f.block, violations);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(f) = ti
                    && let Some(block) = &f.default
                {
                    check_prod_block(block, violations);
                }
            }
        }
        _ => {}
    }
}

fn check_prod_block(block: &Block, violations: &mut Vec<RuleViolation>) {
    walk_block(block, &mut |node| match node {
        AstNode::Attrs(attrs) => {
            if attrs_mention_cfg_test_anywhere(attrs) {
                let line = attrs.first().map_or(1, |a| a.span().start().line);
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line,
                    message: "#[cfg(...test...)] inside production function body is forbidden"
                        .to_owned(),
                });
            }
            if has_mutants_skip(attrs) {
                let line = attrs.first().map_or(1, |a| a.span().start().line);
                violations.push(RuleViolation {
                    rule_id: "SCOPE-002".to_owned(),
                    line,
                    message: "#[mutants::skip] inside production function is forbidden".to_owned(),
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
                });
            }
        }
        AstNode::Expr(_) => {}
    });
}

fn has_mutants_skip(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr_path_string(attr.path()) == "mutants::skip")
}

#[must_use]
pub fn analyze_helper_shattering(file: &File) -> Vec<HelperShatteringMetric> {
    let mut candidates: Vec<(String, usize, usize)> = Vec::new();
    let mut calls_by_caller: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total_calls: BTreeMap<String, usize> = BTreeMap::new();

    for item in &file.items {
        collect_shattering_data(
            item,
            &mut candidates,
            &mut calls_by_caller,
            &mut total_calls,
        );
    }

    let single_use_names: BTreeSet<String> = candidates
        .iter()
        .filter(|(name, _, _)| total_calls.get(name).copied().unwrap_or(0) == 1)
        .map(|(name, _, _)| name.clone())
        .collect();

    let mut caller_of: BTreeMap<String, String> = BTreeMap::new();
    let mut parent_single_use_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (caller, callees) in calls_by_caller {
        for callee in callees {
            if single_use_names.contains(&callee) {
                caller_of.entry(callee).or_insert_with(|| caller.clone());
                *parent_single_use_counts.entry(caller.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut out = Vec::new();
    for (fn_name, body_lines, param_count) in candidates {
        if !single_use_names.contains(&fn_name) {
            continue;
        }
        let parent_fn = caller_of.get(&fn_name).cloned().unwrap_or_default();
        let chained_in_parent = parent_single_use_counts
            .get(&parent_fn)
            .copied()
            .unwrap_or(0)
            >= 3;
        let excessive_params = param_count >= 5;
        if chained_in_parent || excessive_params {
            out.push(HelperShatteringMetric {
                fn_name,
                parent_fn,
                body_lines,
                param_count,
                chained_in_parent,
                excessive_params,
            });
        }
    }
    out
}

fn collect_shattering_data(
    item: &Item,
    candidates: &mut Vec<(String, usize, usize)>,
    calls_by_caller: &mut BTreeMap<String, Vec<String>>,
    total_calls: &mut BTreeMap<String, usize>,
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
            let fn_name = f.sig.ident.to_string();
            let (callees, self_recursive) = collect_fn_calls(&fn_name, &f.block, total_calls);
            calls_by_caller.insert(fn_name, callees);
            if !self_recursive {
                maybe_record_candidate(&f.vis, &f.sig, &f.block, candidates);
            }
        }
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            let is_inherent = imp.trait_.is_none();
            for ii in &imp.items {
                if let ImplItem::Fn(f) = ii
                    && !f.attrs.iter().any(is_test_fn_attr)
                    && !attrs_have_cfg_test(&f.attrs)
                {
                    let fn_name = f.sig.ident.to_string();
                    let (callees, self_recursive) =
                        collect_fn_calls(&fn_name, &f.block, total_calls);
                    calls_by_caller.insert(fn_name, callees);
                    if is_inherent && !self_recursive {
                        maybe_record_candidate(&f.vis, &f.sig, &f.block, candidates);
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_fn_calls(
    fn_name: &str,
    block: &Block,
    total_calls: &mut BTreeMap<String, usize>,
) -> (Vec<String>, bool) {
    let mut callees = Vec::new();
    let mut self_recursive = false;

    walk_block(block, &mut |node| match node {
        AstNode::Expr(Expr::Call(call)) => {
            if let Expr::Path(p) = &*call.func
                && let Some(last) = p.path.segments.last()
            {
                let target = last.ident.to_string();
                if target == fn_name {
                    self_recursive = true;
                } else {
                    callees.push(target.clone());
                    *total_calls.entry(target).or_insert(0) += 1;
                }
            }
        }
        AstNode::Expr(Expr::MethodCall(mc)) => {
            let target = mc.method.to_string();
            if target == fn_name {
                self_recursive = true;
            } else {
                callees.push(target.clone());
                *total_calls.entry(target).or_insert(0) += 1;
            }
        }
        _ => {}
    });

    (callees, self_recursive)
}

fn maybe_record_candidate(
    vis: &Visibility,
    sig: &syn::Signature,
    block: &Block,
    candidates: &mut Vec<(String, usize, usize)>,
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
        candidates.push((sig.ident.to_string(), body_lines, param_count));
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
