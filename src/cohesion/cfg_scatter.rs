use std::collections::{BTreeMap, BTreeSet};

use syn::{Attribute, Expr, File, Item, Meta, MetaList};

const MIN_SCATTERED_CFG_ITEMS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ScatteredCfgItem {
    pub name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh004Finding {
    pub file: String,
    pub condition: String,
    pub count: usize,
    pub items: Vec<ScatteredCfgItem>,
}

pub(super) fn analyze_cfg_scattering(
    parsed_files: &BTreeMap<String, File>,
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<Coh004Finding> {
    let mut findings = Vec::new();
    for (rel_path, ast) in parsed_files {
        if let Some(scope) = scope_files
            && !scope.contains(rel_path)
        {
            continue;
        }
        collect_file_cfg_scatter(rel_path, ast, &mut findings);
    }
    findings
}

fn collect_file_cfg_scatter(rel_path: &str, ast: &File, out: &mut Vec<Coh004Finding>) {
    let mut groups: BTreeMap<String, Vec<ScatteredCfgItem>> = BTreeMap::new();
    for item in &ast.items {
        let Some((name, line, attrs)) = top_level_item_info(item) else {
            continue;
        };
        for feat in extract_cfg_features(attrs) {
            groups.entry(feat).or_default().push(ScatteredCfgItem {
                name: name.clone(),
                line,
            });
        }
    }

    for (condition, items) in groups {
        if items.len() >= MIN_SCATTERED_CFG_ITEMS {
            out.push(Coh004Finding {
                file: rel_path.to_owned(),
                condition,
                count: items.len(),
                items,
            });
        }
    }
}

fn top_level_item_info(item: &Item) -> Option<(String, usize, &[Attribute])> {
    match item {
        Item::Fn(i) => Some((
            i.sig.ident.to_string(),
            i.sig.ident.span().start().line,
            &i.attrs,
        )),
        Item::Struct(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Enum(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Trait(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Type(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Const(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Static(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Mod(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Impl(i) => Some(("impl".to_owned(), i.impl_token.span.start().line, &i.attrs)),
        _ => None,
    }
}

fn extract_cfg_features(attrs: &[Attribute]) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    for attr in attrs {
        if attr.path().is_ident("cfg")
            && let Meta::List(list) = &attr.meta
        {
            collect_features_in_list(list, &mut features);
        }
    }
    features
}

fn collect_features_in_list(list: &MetaList, features: &mut BTreeSet<String>) {
    let parse_res = list.parse_nested_meta(|nested| {
        if nested.path.is_ident("feature") {
            if let Ok(Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            })) = nested.value()?.parse::<Expr>()
            {
                features.insert(format!("feature = \"{}\"", s.value()));
            }
            return Ok(());
        }
        if nested.input.peek(syn::token::Paren) {
            let inner;
            let _p = syn::parenthesized!(inner in nested.input);
            let inner_list = MetaList {
                path: nested.path.clone(),
                delimiter: syn::MacroDelimiter::Paren(syn::token::Paren::default()),
                tokens: inner.parse()?,
            };
            collect_features_in_list(&inner_list, features);
        } else if nested.input.peek(syn::Token![=]) {
            drop(nested.value()?.parse::<Expr>()?);
        }
        Ok(())
    });
    if parse_res.is_err() {
        features.clear();
    }
}
