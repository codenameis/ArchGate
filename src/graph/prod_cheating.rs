use syn::spanned::Spanned;
use syn::{Attribute, Block, Expr, File, ImplItem, Item, TraitItem};

use super::normalize::{
    attrs_have_cfg_not_test, attrs_have_cfg_test, attrs_mention_cfg_test_anywhere, is_test_fn_attr,
    token_stream_mentions_test,
};
use super::summary::RuleViolation;
use super::walk::{AstNode, impl_item_attrs, item_attrs, trait_item_attrs, walk_block, walk_expr};

#[must_use]
pub fn check_prod_test_cheating(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    for item in &file.items {
        check_prod_item(item, &mut violations);
    }
    violations
}

fn check_prod_attrs(attrs: &[Attribute], line: usize, violations: &mut Vec<RuleViolation>) {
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
