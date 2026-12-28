use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit_mut::{self, VisitMut};
use syn::{
    AttrStyle, Attribute, Expr, File, ForeignItem, ImplItem, Item, Meta, Pat, Stmt, TraitItem, Type,
};

struct NormalizeVisitor;

pub fn normalize_file(file: &mut File) {
    NormalizeVisitor.visit_file_mut(file);
}

#[must_use]
pub fn normalize_expr(expr: &Expr) -> Expr {
    let mut cloned = expr.clone();
    NormalizeVisitor.visit_expr_mut(&mut cloned);
    cloned
}

pub(crate) fn for_each_effective_meta<F>(attrs: &[Attribute], mut f: F)
where
    F: FnMut(AttrStyle, usize, &Meta),
{
    for attr in attrs {
        visit_effective_meta(attr.style, attr.span().start().line, &attr.meta, 0, &mut f);
    }
}

fn visit_effective_meta<F>(
    style: AttrStyle,
    fallback_line: usize,
    meta: &Meta,
    depth: usize,
    f: &mut F,
) where
    F: FnMut(AttrStyle, usize, &Meta),
{
    if depth >= 16 {
        return;
    }
    let meta_line = meta.span().start().line;
    let line = if meta_line == 0 {
        fallback_line
    } else {
        meta_line
    };
    let path_str = attr_path_string(meta.path());
    if path_str == "cfg_attr" || path_str.ends_with("::cfg_attr") {
        if let Meta::List(list) = meta {
            for inner_ts in split_top_level_commas(&list.tokens).into_iter().skip(1) {
                if let Ok(inner_meta) = syn::parse2::<Meta>(inner_ts) {
                    visit_effective_meta(style, line, &inner_meta, depth + 1, f);
                }
            }
        }
        return;
    }
    f(style, line, meta);
}

fn split_top_level_commas(tokens: &TokenStream) -> Vec<TokenStream> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for tt in tokens.clone() {
        if matches!(&tt, TokenTree::Punct(p) if p.as_char() == ',') {
            if !current.is_empty() {
                parts.push(std::mem::take(&mut current).into_iter().collect());
            }
        } else {
            current.push(tt);
        }
    }
    if !current.is_empty() {
        parts.push(current.into_iter().collect());
    }
    parts
}

fn attrs_match_cfg_test(attrs: &[Attribute], include_not: bool) -> bool {
    let mut found = false;
    for_each_effective_meta(attrs, |_, _, meta| {
        if !found && meta.path().is_ident("cfg") && cfg_meta_has_test(meta, include_not) {
            found = true;
        }
    });
    found
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

fn eval_cfg_tri(meta: &Meta, test_val: bool) -> TriBool {
    match meta {
        Meta::Path(p) if p.is_ident("test") => {
            if test_val {
                TriBool::True
            } else {
                TriBool::False
            }
        }
        Meta::List(ml) if ml.path.is_ident("not") => {
            let Ok(inner) = ml.parse_args::<Meta>() else {
                return TriBool::Unknown;
            };
            match eval_cfg_tri(&inner, test_val) {
                TriBool::True => TriBool::False,
                TriBool::False => TriBool::True,
                TriBool::Unknown => TriBool::Unknown,
            }
        }
        Meta::List(ml) if ml.path.is_ident("all") => {
            let Ok(items) =
                ml.parse_args_with(Punctuated::<Meta, syn::Token![,]>::parse_terminated)
            else {
                return TriBool::Unknown;
            };
            let mut saw_unknown = false;
            for item in &items {
                match eval_cfg_tri(item, test_val) {
                    TriBool::False => return TriBool::False,
                    TriBool::Unknown => saw_unknown = true,
                    TriBool::True => {}
                }
            }
            if saw_unknown {
                TriBool::Unknown
            } else {
                TriBool::True
            }
        }
        Meta::List(ml) if ml.path.is_ident("any") => {
            let Ok(items) =
                ml.parse_args_with(Punctuated::<Meta, syn::Token![,]>::parse_terminated)
            else {
                return TriBool::Unknown;
            };
            let mut saw_unknown = false;
            for item in &items {
                match eval_cfg_tri(item, test_val) {
                    TriBool::True => return TriBool::True,
                    TriBool::Unknown => saw_unknown = true,
                    TriBool::False => {}
                }
            }
            if saw_unknown {
                TriBool::Unknown
            } else {
                TriBool::False
            }
        }
        _ => TriBool::Unknown,
    }
}

fn for_each_unconditional_cfg<F>(attrs: &[Attribute], test_val: bool, mut f: F)
where
    F: FnMut(&Meta),
{
    for attr in attrs {
        visit_unconditional_cfg(&attr.meta, test_val, 0, &mut f);
    }
}

fn visit_unconditional_cfg<F>(meta: &Meta, test_val: bool, depth: usize, f: &mut F)
where
    F: FnMut(&Meta),
{
    if depth >= 16 {
        return;
    }
    let path_str = attr_path_string(meta.path());
    if path_str == "cfg_attr" || path_str.ends_with("::cfg_attr") {
        if let Meta::List(list) = meta {
            let mut parts = split_top_level_commas(&list.tokens).into_iter();
            let Some(cond_ts) = parts.next() else {
                return;
            };
            let Ok(cond_meta) = syn::parse2::<Meta>(cond_ts) else {
                return;
            };
            if eval_cfg_tri(&cond_meta, test_val) != TriBool::True {
                return;
            }
            for inner_ts in parts {
                if let Ok(inner_meta) = syn::parse2::<Meta>(inner_ts) {
                    visit_unconditional_cfg(&inner_meta, test_val, depth + 1, f);
                }
            }
        }
        return;
    }
    if meta.path().is_ident("cfg")
        && let Ok(ml) = meta.require_list()
        && let Ok(inner) = ml.parse_args::<Meta>()
    {
        f(&inner);
    }
}

#[must_use]
pub fn attrs_have_cfg_test(attrs: &[Attribute]) -> bool {
    let mut found = false;
    for_each_unconditional_cfg(attrs, false, |inner| {
        if !found
            && eval_cfg_tri(inner, false) == TriBool::False
            && eval_cfg_tri(inner, true) != TriBool::False
        {
            found = true;
        }
    });
    found
}

#[must_use]
pub fn attrs_mention_cfg_test_anywhere(attrs: &[Attribute]) -> bool {
    attrs_match_cfg_test(attrs, true)
}

#[must_use]
pub(super) fn attrs_have_cfg_not_test(attrs: &[Attribute]) -> bool {
    let mut found = false;
    for_each_unconditional_cfg(attrs, true, |inner| {
        if !found
            && eval_cfg_tri(inner, true) == TriBool::False
            && eval_cfg_tri(inner, false) != TriBool::False
        {
            found = true;
        }
    });
    found
}

#[must_use]
pub(super) fn token_stream_mentions_test(ts: &TokenStream) -> bool {
    cfg_tokens_has_test(ts, true)
}

#[must_use]
pub fn is_test_fn_attr(attr: &Attribute) -> bool {
    let mut found = false;
    for_each_effective_meta(std::slice::from_ref(attr), |_, _, meta| {
        if let Some(seg) = meta.path().segments.last()
            && matches!(
                seg.ident.to_string().as_str(),
                "test" | "test_case" | "rstest"
            )
        {
            found = true;
        }
    });
    found
}

#[must_use]
pub fn has_ignore_attr(attrs: &[Attribute]) -> bool {
    let mut found = false;
    for_each_effective_meta(attrs, |_, _, meta| {
        if meta
            .path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "ignore")
        {
            found = true;
        }
    });
    found
}

pub(super) fn attr_path_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn cfg_meta_has_test(meta: &Meta, include_not: bool) -> bool {
    let Meta::List(list) = meta else {
        return false;
    };
    let mut found = false;
    let res = list.parse_nested_meta(|nested| {
        if nested.path.is_ident("test") {
            found = true;
            return Ok(());
        }
        let is_comb = nested.path.is_ident("all") || nested.path.is_ident("any");
        let is_not = nested.path.is_ident("not");
        if (is_comb || (include_not && is_not)) && nested.input.peek(syn::token::Paren) {
            let inner;
            let _ = syn::parenthesized!(inner in nested.input);
            let ts: TokenStream = inner.parse()?;
            if cfg_tokens_has_test(&ts, include_not || is_not) {
                found = true;
            }
        } else if nested.input.peek(syn::token::Paren) {
            let inner;
            let _ = syn::parenthesized!(inner in nested.input);
            drop(inner.parse::<TokenStream>()?);
        } else if nested.input.peek(syn::Token![=]) {
            drop(nested.value()?.parse::<Expr>()?);
        }
        Ok(())
    });
    res.is_ok() && found
}

fn cfg_tokens_has_test(ts: &TokenStream, include_not: bool) -> bool {
    let mut group = Group::new(Delimiter::Parenthesis, ts.clone());
    group.set_span(proc_macro2::Span::call_site());
    let ident = proc_macro2::Ident::new("cfg", proc_macro2::Span::call_site());
    let wrapped: TokenStream = [TokenTree::Ident(ident), TokenTree::Group(group)]
        .into_iter()
        .collect();
    syn::parse2::<syn::MetaList>(wrapped)
        .is_ok_and(|ml| cfg_meta_has_test(&Meta::List(ml), include_not))
}

fn strip_doc_attrs(attrs: &mut Vec<Attribute>) {
    attrs.retain(|attr| !attr.path().is_ident("doc"));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenContext {
    TopOrBlock,
    ParenPlain,
    ParenCall,
}

fn pop_trailing<T, P>(punct: &mut Punctuated<T, P>) {
    if punct.trailing_punct() {
        drop(punct.pop_punct());
    }
}

fn normalize_token_stream(ts: TokenStream, ctx: ParenContext) -> TokenStream {
    let raw: Vec<TokenTree> = ts.into_iter().collect();
    let mut out: Vec<TokenTree> = Vec::with_capacity(raw.len());
    let mut prev_was_call = false;

    for tt in raw {
        let next_is_call = match &tt {
            TokenTree::Ident(_) => true,
            TokenTree::Punct(p) => p.as_char() == '!',
            _ => false,
        };
        let transformed = match tt {
            TokenTree::Group(group) => {
                let delim = group.delimiter();
                let child_ctx = if delim == Delimiter::Parenthesis {
                    if prev_was_call {
                        ParenContext::ParenCall
                    } else {
                        ParenContext::ParenPlain
                    }
                } else {
                    ParenContext::TopOrBlock
                };
                let inner = normalize_token_stream(group.stream(), child_ctx);
                let mut new_group = Group::new(delim, inner);
                new_group.set_span(group.span());
                TokenTree::Group(new_group)
            }
            other => other,
        };
        out.push(transformed);
        prev_was_call = next_is_call;
    }

    let ends_with_comma = matches!(out.last(), Some(TokenTree::Punct(p)) if p.as_char() == ',');
    if ends_with_comma {
        let comma_count = out
            .iter()
            .filter(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
            .count();
        let preserve_one_tuple = ctx == ParenContext::ParenPlain && comma_count == 1;
        if !preserve_one_tuple {
            drop(out.pop());
        }
    }
    out.into_iter().collect()
}

impl VisitMut for NormalizeVisitor {
    fn visit_file_mut(&mut self, file: &mut File) {
        strip_doc_attrs(&mut file.attrs);
        visit_mut::visit_file_mut(self, file);
    }

    fn visit_item_mut(&mut self, item: &mut Item) {
        if let Some(attrs) = item_attrs_mut(item) {
            strip_doc_attrs(attrs);
        }
        match item {
            Item::Struct(s) => match &mut s.fields {
                syn::Fields::Named(f) => pop_trailing(&mut f.named),
                syn::Fields::Unnamed(f) => pop_trailing(&mut f.unnamed),
                syn::Fields::Unit => {}
            },
            Item::Enum(e) => pop_trailing(&mut e.variants),
            _ => {}
        }
        visit_mut::visit_item_mut(self, item);
    }

    fn visit_impl_item_mut(&mut self, item: &mut ImplItem) {
        if let Some(attrs) = impl_item_attrs_mut(item) {
            strip_doc_attrs(attrs);
        }
        visit_mut::visit_impl_item_mut(self, item);
    }

    fn visit_trait_item_mut(&mut self, item: &mut TraitItem) {
        if let Some(attrs) = trait_item_attrs_mut(item) {
            strip_doc_attrs(attrs);
        }
        visit_mut::visit_trait_item_mut(self, item);
    }

    fn visit_foreign_item_mut(&mut self, item: &mut ForeignItem) {
        if let Some(attrs) = foreign_item_attrs_mut(item) {
            strip_doc_attrs(attrs);
        }
        visit_mut::visit_foreign_item_mut(self, item);
    }

    fn visit_field_mut(&mut self, field: &mut syn::Field) {
        strip_doc_attrs(&mut field.attrs);
        visit_mut::visit_field_mut(self, field);
    }

    fn visit_variant_mut(&mut self, variant: &mut syn::Variant) {
        strip_doc_attrs(&mut variant.attrs);
        match &mut variant.fields {
            syn::Fields::Named(f) => pop_trailing(&mut f.named),
            syn::Fields::Unnamed(f) => pop_trailing(&mut f.unnamed),
            syn::Fields::Unit => {}
        }
        visit_mut::visit_variant_mut(self, variant);
    }

    fn visit_arm_mut(&mut self, arm: &mut syn::Arm) {
        strip_doc_attrs(&mut arm.attrs);
        visit_mut::visit_arm_mut(self, arm);
    }

    fn visit_stmt_mut(&mut self, stmt: &mut Stmt) {
        if let Stmt::Local(local) = stmt {
            strip_doc_attrs(&mut local.attrs);
        }
        visit_mut::visit_stmt_mut(self, stmt);
    }

    fn visit_signature_mut(&mut self, sig: &mut syn::Signature) {
        pop_trailing(&mut sig.inputs);
        visit_mut::visit_signature_mut(self, sig);
    }

    fn visit_generics_mut(&mut self, generics: &mut syn::Generics) {
        pop_trailing(&mut generics.params);
        visit_mut::visit_generics_mut(self, generics);
    }

    fn visit_angle_bracketed_generic_arguments_mut(
        &mut self,
        args: &mut syn::AngleBracketedGenericArguments,
    ) {
        pop_trailing(&mut args.args);
        visit_mut::visit_angle_bracketed_generic_arguments_mut(self, args);
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        match expr {
            Expr::Call(e) => pop_trailing(&mut e.args),
            Expr::MethodCall(e) => pop_trailing(&mut e.args),
            Expr::Array(e) => pop_trailing(&mut e.elems),
            Expr::Struct(e) => pop_trailing(&mut e.fields),
            Expr::Closure(e) => pop_trailing(&mut e.inputs),
            Expr::Tuple(e) if e.elems.len() != 1 => pop_trailing(&mut e.elems),
            _ => {}
        }
        visit_mut::visit_expr_mut(self, expr);
    }

    fn visit_type_mut(&mut self, ty: &mut Type) {
        if let Type::Tuple(t) = ty
            && t.elems.len() != 1
        {
            pop_trailing(&mut t.elems);
        }
        visit_mut::visit_type_mut(self, ty);
    }

    fn visit_pat_mut(&mut self, pat: &mut Pat) {
        match pat {
            Pat::Tuple(p) if p.elems.len() != 1 => pop_trailing(&mut p.elems),
            Pat::TupleStruct(p) => pop_trailing(&mut p.elems),
            Pat::Slice(p) => pop_trailing(&mut p.elems),
            Pat::Struct(p) => pop_trailing(&mut p.fields),
            _ => {}
        }
        visit_mut::visit_pat_mut(self, pat);
    }

    fn visit_use_tree_mut(&mut self, tree: &mut syn::UseTree) {
        if let syn::UseTree::Group(g) = tree {
            pop_trailing(&mut g.items);
        }
        visit_mut::visit_use_tree_mut(self, tree);
    }

    fn visit_macro_mut(&mut self, mac: &mut syn::Macro) {
        let tokens = std::mem::take(&mut mac.tokens);
        mac.tokens = normalize_token_stream(tokens, ParenContext::TopOrBlock);
        visit_mut::visit_macro_mut(self, mac);
    }
}

fn item_attrs_mut(item: &mut Item) -> Option<&mut Vec<Attribute>> {
    match item {
        Item::Const(i) => Some(&mut i.attrs),
        Item::Enum(i) => Some(&mut i.attrs),
        Item::ExternCrate(i) => Some(&mut i.attrs),
        Item::Fn(i) => Some(&mut i.attrs),
        Item::ForeignMod(i) => Some(&mut i.attrs),
        Item::Impl(i) => Some(&mut i.attrs),
        Item::Macro(i) => Some(&mut i.attrs),
        Item::Mod(i) => Some(&mut i.attrs),
        Item::Static(i) => Some(&mut i.attrs),
        Item::Struct(i) => Some(&mut i.attrs),
        Item::Trait(i) => Some(&mut i.attrs),
        Item::TraitAlias(i) => Some(&mut i.attrs),
        Item::Type(i) => Some(&mut i.attrs),
        Item::Union(i) => Some(&mut i.attrs),
        Item::Use(i) => Some(&mut i.attrs),
        _ => None,
    }
}

fn impl_item_attrs_mut(item: &mut ImplItem) -> Option<&mut Vec<Attribute>> {
    match item {
        ImplItem::Const(i) => Some(&mut i.attrs),
        ImplItem::Fn(i) => Some(&mut i.attrs),
        ImplItem::Macro(i) => Some(&mut i.attrs),
        ImplItem::Type(i) => Some(&mut i.attrs),
        _ => None,
    }
}

fn trait_item_attrs_mut(item: &mut TraitItem) -> Option<&mut Vec<Attribute>> {
    match item {
        TraitItem::Const(i) => Some(&mut i.attrs),
        TraitItem::Fn(i) => Some(&mut i.attrs),
        TraitItem::Macro(i) => Some(&mut i.attrs),
        TraitItem::Type(i) => Some(&mut i.attrs),
        _ => None,
    }
}

fn foreign_item_attrs_mut(item: &mut ForeignItem) -> Option<&mut Vec<Attribute>> {
    match item {
        ForeignItem::Fn(i) => Some(&mut i.attrs),
        ForeignItem::Static(i) => Some(&mut i.attrs),
        ForeignItem::Type(i) => Some(&mut i.attrs),
        ForeignItem::Macro(i) => Some(&mut i.attrs),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cfg_any_with_non_test_feature_is_not_strictly_test_only() {
        use super::{
            attrs_have_cfg_not_test, attrs_have_cfg_test, attrs_mention_cfg_test_anywhere,
        };

        let parse_attrs = |src: &str| {
            syn::parse_file(src)
                .unwrap()
                .items
                .into_iter()
                .next()
                .and_then(|it| match it {
                    syn::Item::Fn(f) => Some(f.attrs),
                    _ => None,
                })
                .unwrap()
        };
        let mixed = parse_attrs("#[cfg(any(test, feature = \"x\"))] fn f() {}");
        assert!(!attrs_have_cfg_test(&mixed));
        assert!(!attrs_have_cfg_not_test(&mixed));
        assert!(attrs_mention_cfg_test_anywhere(&mixed));

        let not_test = parse_attrs("#[cfg(not(test))] fn f() {}");
        assert!(attrs_have_cfg_not_test(&not_test));

        let all_test = parse_attrs("#[cfg(all(test, unix))] fn f() {}");
        assert!(attrs_have_cfg_test(&all_test));

        let any_all_test = parse_attrs("#[cfg(any(test, all(test, unix)))] fn f() {}");
        assert!(attrs_have_cfg_test(&any_all_test));

        let negated = parse_attrs("#[cfg(all(test, not(test)))] fn f() {}");
        assert!(!attrs_have_cfg_test(&negated));

        let dbl_not = parse_attrs("#[cfg(not(not(test)))] fn f() {}");
        assert!(attrs_have_cfg_test(&dbl_not));
        assert!(!attrs_have_cfg_not_test(&dbl_not));

        let nested_mixed = parse_attrs("#[cfg(all(test, any(not(test), unix)))] fn f() {}");
        assert!(attrs_have_cfg_test(&nested_mixed));
        assert!(!attrs_have_cfg_not_test(&nested_mixed));

        let cond_cfg_attr = parse_attrs("#[cfg_attr(unix, cfg(test))] fn f() {}");
        assert!(!attrs_have_cfg_test(&cond_cfg_attr));
        assert!(!attrs_have_cfg_not_test(&cond_cfg_attr));

        let uncond_cfg_attr = parse_attrs("#[cfg_attr(all(), cfg(test))] fn f() {}");
        assert!(attrs_have_cfg_test(&uncond_cfg_attr));
    }
}
