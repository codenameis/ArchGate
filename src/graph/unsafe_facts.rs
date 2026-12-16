use syn::{
    Attribute, Expr, ExprUnsafe, ForeignItem, ImplItem, ImplItemFn, Item, ItemForeignMod,
    ItemTrait, TraitItem, TraitItemFn, Visibility,
};

use super::summary::{UnsafeSurfaceFact, UnsafeUsageFact};

#[derive(Default)]
pub(super) struct UnsafeState {
    pub(super) usages: Vec<UnsafeUsageFact>,
    pub(super) surfaces: Vec<UnsafeSurfaceFact>,
    current_impl: Option<String>,
    current_fn: Option<String>,
    in_pub_trait: bool,
}

pub(super) struct SavedUnsafeScope {
    owner_impl: Option<String>,
    enclosing_fn: Option<String>,
    in_pub_trait: bool,
}

pub(super) fn enter_item(
    state: &mut UnsafeState,
    item: &Item,
    type_name: fn(&syn::Type) -> String,
) -> SavedUnsafeScope {
    let saved = SavedUnsafeScope {
        owner_impl: state.current_impl.clone(),
        enclosing_fn: state.current_fn.clone(),
        in_pub_trait: state.in_pub_trait,
    };
    match item {
        Item::Fn(f) => {
            let name = f.sig.ident.to_string();
            record_sig_unsafe(
                &f.sig,
                matches!(f.vis, Visibility::Public(_)),
                &f.attrs,
                &name,
                state,
            );
            state.current_fn = Some(name);
        }
        Item::Trait(t) => {
            record_trait_unsafe(t, state);
            state.in_pub_trait = matches!(t.vis, Visibility::Public(_));
        }
        Item::Impl(imp) => {
            let owner = type_name(&imp.self_ty);
            if imp.unsafety.is_some() {
                state.usages.push(UnsafeUsageFact {
                    kind: "unsafe_impl".to_owned(),
                    line: imp.impl_token.span.start().line,
                    symbol: owner.clone(),
                });
            }
            state.current_impl = Some(owner);
        }
        Item::ForeignMod(fm) => record_foreign_mod_unsafe(fm, state),
        Item::Mod(_) => {
            state.current_impl = None;
            state.current_fn = None;
            state.in_pub_trait = false;
        }
        _ => {}
    }
    saved
}

pub(super) fn leave_item(state: &mut UnsafeState, saved: SavedUnsafeScope) {
    state.current_impl = saved.owner_impl;
    state.current_fn = saved.enclosing_fn;
    state.in_pub_trait = saved.in_pub_trait;
}

pub(super) fn enter_impl_item(state: &mut UnsafeState, item: &ImplItem) -> Option<String> {
    let prev_fn = state.current_fn.clone();
    if let ImplItem::Fn(f) = item {
        let symbol = format_member_symbol(state.current_impl.as_deref(), &f.sig.ident.to_string());
        record_impl_fn_unsafe(f, &symbol, state);
        state.current_fn = Some(symbol);
    }
    prev_fn
}

pub(super) fn enter_trait_item(state: &mut UnsafeState, item: &TraitItem) -> Option<String> {
    let prev_fn = state.current_fn.clone();
    if let TraitItem::Fn(f) = item {
        let name = f.sig.ident.to_string();
        record_trait_fn_unsafe(f, &name, state);
        state.current_fn = Some(name);
    }
    prev_fn
}

pub(super) fn leave_fn_scope(state: &mut UnsafeState, prev_fn: Option<String>) {
    state.current_fn = prev_fn;
}

pub(super) fn record_expr_unsafe(expr: &ExprUnsafe, state: &mut UnsafeState) {
    let symbol = state
        .current_fn
        .clone()
        .or_else(|| state.current_impl.clone())
        .unwrap_or_else(|| "<top>".to_owned());
    state.usages.push(UnsafeUsageFact {
        kind: "unsafe_block".to_owned(),
        line: expr.unsafe_token.span.start().line,
        symbol,
    });
}

fn record_sig_unsafe(
    sig: &syn::Signature,
    is_pub: bool,
    attrs: &[Attribute],
    symbol: &str,
    state: &mut UnsafeState,
) {
    if sig.unsafety.is_none() {
        return;
    }
    let line = sig.ident.span().start().line;
    state.usages.push(UnsafeUsageFact {
        kind: "unsafe_fn".to_owned(),
        line,
        symbol: symbol.to_owned(),
    });
    if is_pub {
        state.surfaces.push(UnsafeSurfaceFact {
            kind: "pub_unsafe_fn".to_owned(),
            line,
            symbol: symbol.to_owned(),
            has_safety_doc: has_safety_doc(attrs),
        });
    }
}

fn record_impl_fn_unsafe(f: &ImplItemFn, symbol: &str, state: &mut UnsafeState) {
    record_sig_unsafe(
        &f.sig,
        matches!(f.vis, Visibility::Public(_)),
        &f.attrs,
        symbol,
        state,
    );
}

fn record_trait_fn_unsafe(f: &TraitItemFn, symbol: &str, state: &mut UnsafeState) {
    record_sig_unsafe(&f.sig, state.in_pub_trait, &f.attrs, symbol, state);
}

fn record_trait_unsafe(t: &ItemTrait, state: &mut UnsafeState) {
    if t.unsafety.is_none() {
        return;
    }
    let symbol = t.ident.to_string();
    let line = t.ident.span().start().line;
    state.usages.push(UnsafeUsageFact {
        kind: "unsafe_trait".to_owned(),
        line,
        symbol: symbol.clone(),
    });
    if matches!(t.vis, Visibility::Public(_)) {
        state.surfaces.push(UnsafeSurfaceFact {
            kind: "pub_unsafe_trait".to_owned(),
            line,
            symbol,
            has_safety_doc: has_safety_doc(&t.attrs),
        });
    }
}

fn record_foreign_mod_unsafe(fm: &ItemForeignMod, state: &mut UnsafeState) {
    let abi = fm
        .abi
        .name
        .as_ref()
        .map_or_else(|| "C".to_owned(), syn::LitStr::value);
    let mut item_names = Vec::new();
    let mut any_item_doc = false;
    for item in &fm.items {
        if item_names.len() < 3
            && let Some(name) = foreign_item_name(item)
        {
            item_names.push(name);
        }
        if has_safety_doc(foreign_item_attrs(item)) {
            any_item_doc = true;
        }
    }
    let symbol = if item_names.is_empty() {
        abi
    } else {
        format!("{abi}:{}", item_names.join(","))
    };
    let line = fm.abi.extern_token.span.start().line;
    state.usages.push(UnsafeUsageFact {
        kind: "extern_block".to_owned(),
        line,
        symbol: symbol.clone(),
    });
    state.surfaces.push(UnsafeSurfaceFact {
        kind: "extern_block".to_owned(),
        line,
        symbol,
        has_safety_doc: has_safety_doc(&fm.attrs) || any_item_doc,
    });
}

fn foreign_item_name(item: &ForeignItem) -> Option<String> {
    match item {
        ForeignItem::Fn(f) => Some(f.sig.ident.to_string()),
        ForeignItem::Static(s) => Some(s.ident.to_string()),
        ForeignItem::Type(t) => Some(t.ident.to_string()),
        _ => None,
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(f) => &f.attrs,
        ForeignItem::Static(s) => &s.attrs,
        ForeignItem::Type(t) => &t.attrs,
        ForeignItem::Macro(m) => &m.attrs,
        _ => &[],
    }
}

fn format_member_symbol(owner: Option<&str>, name: &str) -> String {
    owner.map_or_else(|| name.to_owned(), |o| format!("{o}::{name}"))
}

fn has_safety_doc(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("doc") {
            return false;
        }
        let syn::Meta::NameValue(nv) = &attr.meta else {
            return false;
        };
        let Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) = &nv.value
        else {
            return false;
        };
        let lower = s.value().to_ascii_lowercase();
        lower.contains("# safety") || lower.contains("safety:")
    })
}
