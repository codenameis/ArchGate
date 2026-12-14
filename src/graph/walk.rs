use syn::{Attribute, Expr, File, ImplItem, Item, Stmt, TraitItem};

pub(super) enum AstNode<'a> {
    Attrs(&'a [Attribute]),
    Macro(&'a syn::Macro),
    Expr(&'a Expr),
}

pub(super) fn walk_file<F>(file: &File, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    cb(AstNode::Attrs(&file.attrs));
    for item in &file.items {
        walk_item(item, cb);
    }
}

fn walk_item<F>(item: &Item, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    if let Some(attrs) = item_attrs(item) {
        cb(AstNode::Attrs(attrs));
    }
    match item {
        Item::Fn(f) => walk_block(&f.block, cb),
        Item::Mod(m) => {
            if let Some((_, items)) = &m.content {
                for child in items {
                    walk_item(child, cb);
                }
            }
        }
        Item::Impl(imp) => imp.items.iter().for_each(|ii| walk_impl_item(ii, cb)),
        Item::Trait(tr) => tr.items.iter().for_each(|ti| walk_trait_item(ti, cb)),
        Item::Struct(s) => s.fields.iter().for_each(|f| cb(AstNode::Attrs(&f.attrs))),
        Item::Enum(e) => {
            for v in &e.variants {
                cb(AstNode::Attrs(&v.attrs));
                v.fields.iter().for_each(|f| cb(AstNode::Attrs(&f.attrs)));
            }
        }
        Item::Const(c) => walk_expr(&c.expr, cb),
        Item::Static(s) => walk_expr(&s.expr, cb),
        Item::Macro(m) => cb(AstNode::Macro(&m.mac)),
        _ => {}
    }
}

fn walk_impl_item<F>(item: &ImplItem, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    match item {
        ImplItem::Fn(f) => {
            cb(AstNode::Attrs(&f.attrs));
            walk_block(&f.block, cb);
        }
        ImplItem::Const(c) => {
            cb(AstNode::Attrs(&c.attrs));
            walk_expr(&c.expr, cb);
        }
        ImplItem::Type(t) => cb(AstNode::Attrs(&t.attrs)),
        ImplItem::Macro(m) => {
            cb(AstNode::Attrs(&m.attrs));
            cb(AstNode::Macro(&m.mac));
        }
        _ => {}
    }
}

fn walk_trait_item<F>(item: &TraitItem, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    match item {
        TraitItem::Fn(f) => {
            cb(AstNode::Attrs(&f.attrs));
            if let Some(block) = &f.default {
                walk_block(block, cb);
            }
        }
        TraitItem::Const(c) => {
            cb(AstNode::Attrs(&c.attrs));
            if let Some((_, expr)) = &c.default {
                walk_expr(expr, cb);
            }
        }
        TraitItem::Type(t) => cb(AstNode::Attrs(&t.attrs)),
        TraitItem::Macro(m) => {
            cb(AstNode::Attrs(&m.attrs));
            cb(AstNode::Macro(&m.mac));
        }
        _ => {}
    }
}

pub(super) fn walk_block<F>(block: &syn::Block, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                cb(AstNode::Attrs(&local.attrs));
                if let Some(init) = &local.init {
                    walk_expr(&init.expr, cb);
                    if let Some((_, diverge)) = &init.diverge {
                        walk_expr(diverge, cb);
                    }
                }
            }
            Stmt::Item(item) => walk_item(item, cb),
            Stmt::Expr(expr, _) => walk_expr(expr, cb),
            Stmt::Macro(m) => {
                cb(AstNode::Attrs(&m.attrs));
                cb(AstNode::Macro(&m.mac));
            }
        }
    }
}

fn walk_expr<F>(expr: &Expr, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    if let Some(attrs) = expr_attrs(expr) {
        cb(AstNode::Attrs(attrs));
    }
    cb(AstNode::Expr(expr));
    match expr {
        Expr::Array(e) => e.elems.iter().for_each(|x| walk_expr(x, cb)),
        Expr::Assign(e) => {
            walk_expr(&e.left, cb);
            walk_expr(&e.right, cb);
        }
        Expr::Binary(e) => {
            walk_expr(&e.left, cb);
            walk_expr(&e.right, cb);
        }
        Expr::Call(e) => {
            walk_expr(&e.func, cb);
            e.args.iter().for_each(|x| walk_expr(x, cb));
        }
        Expr::MethodCall(e) => {
            walk_expr(&e.receiver, cb);
            e.args.iter().for_each(|x| walk_expr(x, cb));
        }
        Expr::Cast(e) => walk_expr(&e.expr, cb),
        Expr::Field(e) => walk_expr(&e.base, cb),
        Expr::Index(e) => {
            walk_expr(&e.expr, cb);
            walk_expr(&e.index, cb);
        }
        Expr::Let(e) => walk_expr(&e.expr, cb),
        Expr::Paren(e) => walk_expr(&e.expr, cb),
        Expr::Reference(e) => walk_expr(&e.expr, cb),
        Expr::Try(e) => walk_expr(&e.expr, cb),
        Expr::Unary(e) => walk_expr(&e.expr, cb),
        Expr::Group(e) => walk_expr(&e.expr, cb),
        Expr::Tuple(e) => e.elems.iter().for_each(|x| walk_expr(x, cb)),
        _ => walk_expr_compound(expr, cb),
    }
}

fn walk_expr_compound<F>(expr: &Expr, cb: &mut F)
where
    F: FnMut(AstNode<'_>),
{
    match expr {
        Expr::Async(e) => walk_block(&e.block, cb),
        Expr::Block(e) => walk_block(&e.block, cb),
        Expr::Closure(e) => walk_expr(&e.body, cb),
        Expr::ForLoop(e) => {
            walk_expr(&e.expr, cb);
            walk_block(&e.body, cb);
        }
        Expr::If(e) => {
            walk_expr(&e.cond, cb);
            walk_block(&e.then_branch, cb);
            if let Some((_, else_br)) = &e.else_branch {
                walk_expr(else_br, cb);
            }
        }
        Expr::Loop(e) => walk_block(&e.body, cb),
        Expr::Macro(e) => cb(AstNode::Macro(&e.mac)),
        Expr::Match(e) => {
            walk_expr(&e.expr, cb);
            for arm in &e.arms {
                cb(AstNode::Attrs(&arm.attrs));
                if let Some((_, guard)) = &arm.guard {
                    walk_expr(guard, cb);
                }
                walk_expr(&arm.body, cb);
            }
        }
        Expr::Range(e) => {
            e.start.iter().for_each(|s| walk_expr(s, cb));
            e.end.iter().for_each(|end| walk_expr(end, cb));
        }
        Expr::Repeat(e) => {
            walk_expr(&e.expr, cb);
            walk_expr(&e.len, cb);
        }
        Expr::Return(e) => e.expr.iter().for_each(|v| walk_expr(v, cb)),
        Expr::Struct(e) => {
            e.fields.iter().for_each(|f| walk_expr(&f.expr, cb));
            e.rest.iter().for_each(|r| walk_expr(r, cb));
        }
        Expr::TryBlock(e) => walk_block(&e.block, cb),
        Expr::Unsafe(e) => walk_block(&e.block, cb),
        Expr::While(e) => {
            walk_expr(&e.cond, cb);
            walk_block(&e.body, cb);
        }
        _ => {}
    }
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

fn expr_attrs(expr: &Expr) -> Option<&[Attribute]> {
    match expr {
        Expr::Array(e) => Some(&e.attrs),
        Expr::Assign(e) => Some(&e.attrs),
        Expr::Async(e) => Some(&e.attrs),
        Expr::Binary(e) => Some(&e.attrs),
        Expr::Block(e) => Some(&e.attrs),
        Expr::Break(e) => Some(&e.attrs),
        Expr::Call(e) => Some(&e.attrs),
        Expr::Cast(e) => Some(&e.attrs),
        Expr::Closure(e) => Some(&e.attrs),
        Expr::Continue(e) => Some(&e.attrs),
        Expr::Field(e) => Some(&e.attrs),
        Expr::ForLoop(e) => Some(&e.attrs),
        Expr::Group(e) => Some(&e.attrs),
        Expr::If(e) => Some(&e.attrs),
        Expr::Index(e) => Some(&e.attrs),
        Expr::Let(e) => Some(&e.attrs),
        Expr::Loop(e) => Some(&e.attrs),
        Expr::Macro(e) => Some(&e.attrs),
        Expr::Match(e) => Some(&e.attrs),
        Expr::MethodCall(e) => Some(&e.attrs),
        Expr::Paren(e) => Some(&e.attrs),
        Expr::Path(e) => Some(&e.attrs),
        Expr::Range(e) => Some(&e.attrs),
        Expr::Reference(e) => Some(&e.attrs),
        Expr::Repeat(e) => Some(&e.attrs),
        Expr::Return(e) => Some(&e.attrs),
        Expr::Struct(e) => Some(&e.attrs),
        Expr::Try(e) => Some(&e.attrs),
        Expr::TryBlock(e) => Some(&e.attrs),
        Expr::Tuple(e) => Some(&e.attrs),
        Expr::Unary(e) => Some(&e.attrs),
        Expr::Unsafe(e) => Some(&e.attrs),
        Expr::While(e) => Some(&e.attrs),
        _ => None,
    }
}
