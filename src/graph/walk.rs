use syn::visit::{self, Visit};
use syn::{Attribute, Block, Expr, File, ImplItem, Item, TraitItem};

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
