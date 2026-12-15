use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Block, Expr, File, ImplItem, Item, TraitItem};

use super::normalize::attrs_have_cfg_test;

pub(super) enum AstNode<'a> {
    Attrs(&'a [Attribute]),
    Macro(&'a syn::Macro),
    Expr(&'a Expr),
}

struct NodeVisitor<'f, F> {
    cb: &'f mut F,
}

impl<'ast, F: FnMut(&AstNode<'_>)> Visit<'ast> for NodeVisitor<'_, F> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        (self.cb)(&AstNode::Attrs(std::slice::from_ref(node)));
        visit::visit_attribute(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        (self.cb)(&AstNode::Macro(node));
        visit::visit_macro(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        (self.cb)(&AstNode::Expr(node));
        visit::visit_expr(self, node);
    }
}

pub(super) fn walk_file<F>(file: &File, mut cb: F)
where
    F: FnMut(&AstNode<'_>),
{
    NodeVisitor { cb: &mut cb }.visit_file(file);
}

pub(super) fn walk_block<F>(block: &Block, mut cb: F)
where
    F: FnMut(&AstNode<'_>),
{
    NodeVisitor { cb: &mut cb }.visit_block(block);
}

pub(super) fn walk_expr<F>(expr: &Expr, mut cb: F)
where
    F: FnMut(&AstNode<'_>),
{
    NodeVisitor { cb: &mut cb }.visit_expr(expr);
}

pub(super) fn item_attrs(item: &Item) -> Option<&[Attribute]> {
    match item {
        Item::Const(i) => Some(&i.attrs),
        Item::Enum(i) => Some(&i.attrs),
        Item::ExternCrate(i) => Some(&i.attrs),
        Item::Fn(i) => Some(&i.attrs),
        Item::ForeignMod(i) => Some(&i.attrs),
        Item::Impl(i) => Some(&i.attrs),
        Item::Macro(i) => Some(&i.attrs),
        Item::Mod(i) => Some(&i.attrs),
        Item::Static(i) => Some(&i.attrs),
        Item::Struct(i) => Some(&i.attrs),
        Item::Trait(i) => Some(&i.attrs),
        Item::TraitAlias(i) => Some(&i.attrs),
        Item::Type(i) => Some(&i.attrs),
        Item::Union(i) => Some(&i.attrs),
        Item::Use(i) => Some(&i.attrs),
        _ => None,
    }
}

pub(super) fn impl_item_attrs(item: &ImplItem) -> Option<&[Attribute]> {
    match item {
        ImplItem::Const(i) => Some(&i.attrs),
        ImplItem::Fn(i) => Some(&i.attrs),
        ImplItem::Macro(i) => Some(&i.attrs),
        ImplItem::Type(i) => Some(&i.attrs),
        _ => None,
    }
}

pub(super) fn trait_item_attrs(item: &TraitItem) -> Option<&[Attribute]> {
    match item {
        TraitItem::Const(i) => Some(&i.attrs),
        TraitItem::Fn(i) => Some(&i.attrs),
        TraitItem::Macro(i) => Some(&i.attrs),
        TraitItem::Type(i) => Some(&i.attrs),
        _ => None,
    }
}

pub(super) fn compute_dual_loc(file: &File, src: &str) -> (usize, usize) {
    let total_lines = src.lines().count();
    if total_lines == 0 {
        return (0, 0);
    }
    if attrs_have_cfg_test(&file.attrs) {
        return (0, total_lines);
    }

    let mut spans = Vec::new();
    collect_cfg_test_spans(&file.items, total_lines, &mut spans);
    spans.sort_unstable();

    let mut excluded_lines = 0_usize;
    let mut cur: Option<(usize, usize)> = None;
    for (start, end) in spans {
        match cur {
            Some((cs, ce)) if start <= ce.saturating_add(1) => {
                cur = Some((cs, ce.max(end)));
            }
            Some((cs, ce)) => {
                excluded_lines += ce - cs + 1;
                cur = Some((start, end));
            }
            None => cur = Some((start, end)),
        }
    }
    if let Some((cs, ce)) = cur {
        excluded_lines += ce - cs + 1;
    }
    (total_lines.saturating_sub(excluded_lines), total_lines)
}

fn collect_cfg_test_spans(items: &[Item], total_lines: usize, spans: &mut Vec<(usize, usize)>) {
    for item in items {
        let attrs = item_attrs(item).unwrap_or(&[]);
        if attrs_have_cfg_test(attrs) {
            push_span_with_attrs(item.span(), attrs, total_lines, spans);
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_cfg_test_spans(inner, total_lines, spans);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    let ii_attrs = impl_item_attrs(ii).unwrap_or(&[]);
                    if attrs_have_cfg_test(ii_attrs) {
                        push_span_with_attrs(ii.span(), ii_attrs, total_lines, spans);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    let ti_attrs = trait_item_attrs(ti).unwrap_or(&[]);
                    if attrs_have_cfg_test(ti_attrs) {
                        push_span_with_attrs(ti.span(), ti_attrs, total_lines, spans);
                    }
                }
            }
            _ => {}
        }
    }
}

fn push_span_with_attrs(
    item_span: proc_macro2::Span,
    attrs: &[Attribute],
    total_lines: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    let mut start = item_span.start().line;
    let mut end = item_span.end().line;
    for attr in attrs {
        start = start.min(attr.span().start().line);
        end = end.max(attr.span().end().line);
    }
    let clamped_start = start.max(1).min(total_lines);
    let clamped_end = end.max(clamped_start).min(total_lines);
    spans.push((clamped_start, clamped_end));
}

pub(super) fn collect_self_field_mutations(block: &Block, fields: &mut BTreeSet<String>) {
    walk_block(block, |node| match node {
        AstNode::Expr(Expr::Assign(a)) => {
            if let Some(field) = self_field_name(&a.left) {
                fields.insert(field);
            }
        }
        AstNode::Expr(Expr::Binary(b)) if is_assign_op(b.op) => {
            if let Some(field) = self_field_name(&b.left) {
                fields.insert(field);
            }
        }
        AstNode::Expr(Expr::Reference(r)) if r.mutability.is_some() => {
            if let Some(field) = self_field_name(&r.expr) {
                fields.insert(field);
            }
        }
        AstNode::Expr(Expr::MethodCall(mc)) => {
            if let Some(field) = self_field_name(&mc.receiver) {
                fields.insert(field);
            }
        }
        AstNode::Attrs(_) | AstNode::Macro(_) | AstNode::Expr(_) => {}
    });
}

fn self_field_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(ef) => {
            if let Expr::Path(p) = ef.base.as_ref()
                && p.path.is_ident("self")
                && let syn::Member::Named(ident) = &ef.member
            {
                return Some(ident.to_string());
            }
            self_field_name(&ef.base)
        }
        Expr::Index(ei) => self_field_name(&ei.expr),
        Expr::Paren(ep) => self_field_name(&ep.expr),
        Expr::Unary(eu) => self_field_name(&eu.expr),
        _ => None,
    }
}

const fn is_assign_op(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}
