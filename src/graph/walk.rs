use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ForeignItem, ImplItem, Item, ItemForeignMod, ItemTrait, Meta,
    TraitItem, Visibility,
};

use super::normalize::{attr_path_string, for_each_effective_meta};
use super::summary::{UnsafeDocStatus, UnsafeUsageFact};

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

pub(super) fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(f) => &f.attrs,
        ForeignItem::Static(s) => &s.attrs,
        ForeignItem::Type(t) => &t.attrs,
        ForeignItem::Macro(m) => &m.attrs,
        _ => &[],
    }
}

pub(super) fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Unsafe(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        _ => &[],
    }
}

pub(super) fn classify_item_doc(
    attrs: &[Attribute],
    lines: &[&str],
    earliest_line: usize,
    target_line: usize,
) -> UnsafeDocStatus {
    let mut has_colon = false;
    for attr in attrs {
        if attr.path().is_ident("doc")
            && let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let text = s.value();
            if text.to_ascii_lowercase().contains("# safety") {
                return UnsafeDocStatus::SafetyDocHeader;
            }
            has_colon |= contains_safety_colon(&text);
        }
    }
    if has_colon || has_safety_comment_above(lines, earliest_line, target_line) {
        UnsafeDocStatus::SafetyComment
    } else {
        UnsafeDocStatus::Missing
    }
}

fn contains_safety_colon(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some((before, after)) = rest.split_once("safety:") {
        let valid_prefix = before
            .as_bytes()
            .last()
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        if valid_prefix && !after.trim().is_empty() {
            return true;
        }
        rest = after;
    }
    false
}

pub(super) fn has_safety_comment_above(
    lines: &[&str],
    earliest_line: usize,
    target_line: usize,
) -> bool {
    if let Some(target_raw) = target_line.checked_sub(1).and_then(|i| lines.get(i))
        && let Some((before_unsafe, _)) = target_raw.split_once("unsafe")
        && let Some((_, tail)) = before_unsafe.rsplit_once("/*")
        && contains_safety_colon(tail.trim_end_matches("*/"))
    {
        return true;
    }
    if scan_range_for_safety(lines, earliest_line, target_line) {
        return true;
    }
    let mut cur = earliest_line.saturating_sub(1);
    let mut up_block = false;
    while cur > 0 {
        let Some(t) = lines.get(cur - 1).map(|s| s.trim()) else {
            break;
        };
        if t.is_empty() {
            break;
        }
        if t.starts_with("//") {
            if contains_safety_colon(t.trim_start_matches('/')) {
                return true;
            }
        } else if up_block || t.contains("*/") {
            let chunk = if up_block {
                t
            } else {
                t.split("*/").next().unwrap_or("")
            };
            let body = chunk.rsplit_once("/*").map_or(chunk, |(_, b)| b);
            if contains_safety_colon(body.trim_start_matches('*')) {
                return true;
            }
            up_block = !t.contains("/*");
        } else {
            break;
        }
        cur -= 1;
    }
    false
}

pub(super) fn scan_range_for_safety(lines: &[&str], start: usize, end_exclusive: usize) -> bool {
    let mut in_block = false;
    for ln in start..end_exclusive {
        let Some(t) = ln
            .checked_sub(1)
            .and_then(|i| lines.get(i))
            .map(|s| s.trim())
        else {
            continue;
        };
        if t.starts_with("//") && contains_safety_colon(t.trim_start_matches('/')) {
            return true;
        }
        if t.starts_with("/*") {
            in_block = !t.contains("*/");
            if contains_safety_colon(t.trim_start_matches("/*").trim_end_matches("*/")) {
                return true;
            }
        } else if in_block {
            if contains_safety_colon(t.trim_start_matches('*').trim_end_matches("*/")) {
                return true;
            }
            in_block = !t.contains("*/");
        }
    }
    false
}

pub(super) fn first_attr_line(attrs: &[Attribute]) -> Option<usize> {
    attrs
        .iter()
        .map(|a| a.span().start().line)
        .filter(|&l| l > 0)
        .min()
}

pub(super) fn first_unsafe_item_attr_line(attrs: &[Attribute]) -> Option<usize> {
    let mut found = None;
    for_each_effective_meta(attrs, |_, line, meta| {
        if found.is_none() && is_unsafe_item_meta(meta) {
            found = Some(line);
        }
    });
    found
}

fn is_unsafe_item_meta(meta: &Meta) -> bool {
    let path = attr_path_string(meta.path());
    if matches!(path.as_str(), "no_mangle" | "export_name" | "link_section") {
        return true;
    }
    if path == "unsafe"
        && let Meta::List(list) = meta
    {
        let mut matched = false;
        drop(list.parse_nested_meta(|nested| {
            let inner = attr_path_string(&nested.path);
            if matches!(
                inner.as_str(),
                "no_mangle" | "export_name" | "link_section" | "naked"
            ) {
                matched = true;
            }
            if nested.input.peek(syn::Token![=]) {
                drop(nested.value()?.parse::<Expr>()?);
            }
            Ok(())
        }));
        return matched;
    }
    false
}

pub(super) fn trait_usage(tr: &ItemTrait, lines: &[&str]) -> Option<UnsafeUsageFact> {
    tr.unsafety?;
    let line = tr.ident.span().start().line;
    let unsafe_line = tr.unsafety.map_or(line, |u| u.span.start().line).min(line);
    let attr_start = first_attr_line(&tr.attrs)
        .unwrap_or(unsafe_line)
        .min(unsafe_line);
    let doc_status = classify_item_doc(&tr.attrs, lines, attr_start, unsafe_line);
    Some(UnsafeUsageFact {
        kind: "unsafe_trait".to_owned(),
        line,
        span_start: attr_start,
        span_end: tr.brace_token.span.open().start().line.max(attr_start),
        symbol: tr.ident.to_string(),
        doc_status,
        is_pub: matches!(tr.vis, Visibility::Public(_)),
        unsafe_op_count: 0,
        direct_unsafe_ops: 0,
    })
}

pub(super) fn foreign_mod_usage(fm: &ItemForeignMod, lines: &[&str]) -> UnsafeUsageFact {
    let abi = fm
        .abi
        .name
        .as_ref()
        .map_or_else(|| "C".to_owned(), syn::LitStr::value);
    let mut names = Vec::new();
    let mut any_item_doc = false;
    for item in &fm.items {
        if names.len() < 3
            && let Some(name) = foreign_item_name(item)
        {
            names.push(name);
        }
        let i_line = item.span().start().line;
        let i_attrs = foreign_item_attrs(item);
        let i_start = first_attr_line(i_attrs).unwrap_or(i_line).min(i_line);
        any_item_doc |=
            classify_item_doc(i_attrs, lines, i_start, i_line) != UnsafeDocStatus::Missing;
    }
    let symbol = if names.is_empty() {
        abi
    } else {
        format!("{abi}:{}", names.join(","))
    };
    let extern_line = fm.abi.extern_token.span.start().line;
    let unsafe_line = fm
        .unsafety
        .map_or(extern_line, |u| u.span.start().line)
        .min(extern_line);
    let attr_start = first_attr_line(&fm.attrs)
        .unwrap_or(unsafe_line)
        .min(unsafe_line);
    let block_doc = classify_item_doc(&fm.attrs, lines, attr_start, unsafe_line);
    let doc_status = if block_doc != UnsafeDocStatus::Missing {
        block_doc
    } else if any_item_doc {
        UnsafeDocStatus::SafetyComment
    } else {
        UnsafeDocStatus::Missing
    };
    UnsafeUsageFact {
        kind: "extern_block".to_owned(),
        line: extern_line,
        span_start: attr_start,
        span_end: fm.brace_token.span.close().end().line.max(attr_start),
        symbol,
        doc_status,
        is_pub: false,
        unsafe_op_count: 0,
        direct_unsafe_ops: 0,
    }
}

fn foreign_item_name(item: &ForeignItem) -> Option<String> {
    match item {
        ForeignItem::Fn(f) => Some(f.sig.ident.to_string()),
        ForeignItem::Static(s) => Some(s.ident.to_string()),
        ForeignItem::Type(t) => Some(t.ident.to_string()),
        _ => None,
    }
}

pub(super) fn type_name_of(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Unknown".to_owned(), |s| s.ident.to_string()),
        syn::Type::Reference(tr) => type_name_of(&tr.elem),
        _ => "Anonymous".to_owned(),
    }
}

pub(super) fn impl_usage(
    imp: &syn::ItemImpl,
    lines: &[&str],
    owner: &str,
) -> Option<UnsafeUsageFact> {
    imp.unsafety?;
    let line = imp.impl_token.span.start().line;
    let unsafe_line = imp.unsafety.map_or(line, |u| u.span.start().line).min(line);
    let attr_start = first_attr_line(&imp.attrs)
        .unwrap_or(unsafe_line)
        .min(unsafe_line);
    let doc_status = classify_item_doc(&imp.attrs, lines, attr_start, unsafe_line);
    Some(UnsafeUsageFact {
        kind: "unsafe_impl".to_owned(),
        line,
        span_start: attr_start,
        span_end: imp.brace_token.span.open().start().line.max(attr_start),
        symbol: owner.to_owned(),
        doc_status,
        is_pub: false,
        unsafe_op_count: 0,
        direct_unsafe_ops: 0,
    })
}

pub(super) fn static_attr_usage(st: &syn::ItemStatic, lines: &[&str]) -> Option<UnsafeUsageFact> {
    first_unsafe_item_attr_line(&st.attrs)?;
    let line = st.ident.span().start().line;
    let kw_line = st.static_token.span.start().line;
    let attr_start = first_attr_line(&st.attrs).unwrap_or(kw_line).min(kw_line);
    let doc_status = classify_item_doc(&st.attrs, lines, attr_start, kw_line);
    Some(UnsafeUsageFact {
        kind: "unsafe_attr".to_owned(),
        line,
        span_start: attr_start,
        span_end: st.span().end().line.max(attr_start),
        symbol: st.ident.to_string(),
        doc_status,
        is_pub: matches!(st.vis, Visibility::Public(_)),
        unsafe_op_count: 0,
        direct_unsafe_ops: 0,
    })
}

pub(super) fn expr_clears_stmt(node: &Expr) -> bool {
    matches!(
        node,
        Expr::Unsafe(_)
            | Expr::Block(_)
            | Expr::If(_)
            | Expr::Match(_)
            | Expr::Loop(_)
            | Expr::While(_)
            | Expr::ForLoop(_)
            | Expr::Closure(_)
            | Expr::Async(_)
    )
}
