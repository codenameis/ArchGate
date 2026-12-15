use std::collections::BTreeSet;

use proc_macro2::TokenTree;
use syn::visit::{self, Visit};
use syn::{Block, ImplItem, Item, TraitItem, UseTree, Visibility};

use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::{
    LocalAstSummary, ProdItemKindFact, ReexportEntry, TestOnlyImportFact, UnderscoreUseFact,
};

pub(super) struct UseLeaf {
    pub(super) segments: Vec<String>,
    pub(super) alias: Option<String>,
    line: usize,
    pub(super) is_glob: bool,
}

pub(super) fn walk_use_tree(
    tree: &UseTree,
    prefix: &[String],
    fallback_line: usize,
    out: &mut Vec<UseLeaf>,
) {
    match tree {
        UseTree::Path(p) => {
            let mut next = prefix.to_vec();
            next.push(p.ident.to_string());
            walk_use_tree(&p.tree, &next, fallback_line, out);
        }
        UseTree::Name(n) => {
            let mut segments = prefix.to_vec();
            if n.ident != "self" {
                segments.push(n.ident.to_string());
            }
            let ln = n.ident.span().start().line;
            out.push(UseLeaf {
                segments,
                alias: None,
                line: if ln == 0 { fallback_line } else { ln },
                is_glob: false,
            });
        }
        UseTree::Rename(r) => {
            let mut segments = prefix.to_vec();
            if r.ident != "self" {
                segments.push(r.ident.to_string());
            }
            let ln = r.ident.span().start().line;
            out.push(UseLeaf {
                segments,
                alias: Some(r.rename.to_string()),
                line: if ln == 0 { fallback_line } else { ln },
                is_glob: false,
            });
        }
        UseTree::Glob(_) => out.push(UseLeaf {
            segments: prefix.to_vec(),
            alias: None,
            line: fallback_line,
            is_glob: true,
        }),
        UseTree::Group(g) => g
            .items
            .iter()
            .for_each(|it| walk_use_tree(it, prefix, fallback_line, out)),
    }
}

pub(super) fn collect_block_idents(block: &Block) -> BTreeSet<String> {
    let mut dummy_uses = Vec::new();
    let mut idents = BTreeSet::new();
    IdentUseVisitor {
        skip_tests: false,
        underscore_uses: &mut dummy_uses,
        idents: &mut idents,
    }
    .visit_block(block);
    idents
}

pub(super) fn item_is_test_boundary(item: &Item) -> bool {
    super::walk::item_attrs(item).is_some_and(attrs_have_cfg_test)
        || matches!(item, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr))
}

pub(super) fn extract_module_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }

    let mut top_private_uses: Vec<(String, usize)> = Vec::new();
    collect_top_level_items(ast, summary, &mut top_private_uses);

    let has_tests = ast.items.iter().any(item_has_inline_tests);
    let mut prod_idents = BTreeSet::new();
    let mut test_idents = BTreeSet::new();

    for item in &ast.items {
        if item_is_test_boundary(item) {
            if has_tests {
                let mut dummy_uses = Vec::new();
                IdentUseVisitor {
                    skip_tests: false,
                    underscore_uses: &mut dummy_uses,
                    idents: &mut test_idents,
                }
                .visit_item(item);
            }
        } else if let Item::Use(u) = item {
            record_underscore_uses(u, &mut summary.underscore_uses);
        } else {
            IdentUseVisitor {
                skip_tests: true,
                underscore_uses: &mut summary.underscore_uses,
                idents: &mut prod_idents,
            }
            .visit_item(item);
        }
    }

    if has_tests {
        for (sym, line) in top_private_uses {
            if !prod_idents.contains(&sym) && test_idents.contains(&sym) {
                summary.test_only_imports.push(TestOnlyImportFact {
                    symbol: sym,
                    line,
                    is_late_use: false,
                });
            }
        }
    }
}

fn collect_top_level_items(
    ast: &syn::File,
    summary: &mut LocalAstSummary,
    top_private_uses: &mut Vec<(String, usize)>,
) {
    let mut seen_code = false;
    for item in &ast.items {
        if super::walk::item_attrs(item).is_some_and(attrs_have_cfg_test) {
            continue;
        }
        record_item_kind(item, &mut summary.prod_item_kinds);
        match item {
            Item::Mod(m) if m.content.is_none() => {}
            Item::ExternCrate(_) => {}
            Item::Use(u) => {
                let mut leaves = Vec::new();
                walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
                for leaf in leaves
                    .into_iter()
                    .filter(|l| !l.is_glob && l.alias.as_deref() != Some("_"))
                {
                    let bound = leaf
                        .alias
                        .clone()
                        .or_else(|| leaf.segments.last().cloned())
                        .unwrap_or_default();
                    if bound.is_empty() {
                        continue;
                    }
                    if matches!(u.vis, Visibility::Inherited) {
                        top_private_uses.push((bound.clone(), leaf.line));
                    } else if !leaf.segments.is_empty() {
                        summary.reexport_edges.push(ReexportEntry {
                            alias: bound.clone(),
                            segments: leaf.segments,
                        });
                    }
                    if seen_code {
                        summary.test_only_imports.push(TestOnlyImportFact {
                            symbol: bound,
                            line: leaf.line,
                            is_late_use: true,
                        });
                    }
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {}
            _ => seen_code = true,
        }
    }
}

fn record_item_kind(item: &Item, out: &mut Vec<ProdItemKindFact>) {
    let (name, is_trait) = match item {
        Item::Trait(i) => (i.ident.to_string(), true),
        Item::TraitAlias(i) => (i.ident.to_string(), true),
        Item::Struct(i) => (i.ident.to_string(), false),
        Item::Enum(i) => (i.ident.to_string(), false),
        Item::Fn(i) => (i.sig.ident.to_string(), false),
        Item::Const(i) => (i.ident.to_string(), false),
        Item::Static(i) => (i.ident.to_string(), false),
        Item::Type(i) => (i.ident.to_string(), false),
        Item::Mod(i) => (i.ident.to_string(), false),
        Item::Union(i) => (i.ident.to_string(), false),
        Item::Macro(i) => match &i.ident {
            Some(id) => (id.to_string(), false),
            None => return,
        },
        _ => return,
    };
    out.push(ProdItemKindFact { name, is_trait });
}

fn item_has_inline_tests(item: &Item) -> bool {
    match item {
        Item::Fn(f) => f.attrs.iter().any(is_test_fn_attr) || attrs_have_cfg_test(&f.attrs),
        Item::Mod(m) => {
            attrs_have_cfg_test(&m.attrs)
                || m.content
                    .as_ref()
                    .is_some_and(|(_, inner)| inner.iter().any(item_has_inline_tests))
        }
        _ => super::walk::item_attrs(item).is_some_and(attrs_have_cfg_test),
    }
}

fn record_underscore_uses(u: &syn::ItemUse, out: &mut Vec<UnderscoreUseFact>) {
    let mut leaves = Vec::new();
    walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
    for leaf in leaves {
        if leaf.alias.as_deref() == Some("_") && !leaf.segments.is_empty() {
            out.push(UnderscoreUseFact {
                segments: leaf.segments,
                line: leaf.line,
            });
        }
    }
}

struct IdentUseVisitor<'a> {
    skip_tests: bool,
    underscore_uses: &'a mut Vec<UnderscoreUseFact>,
    idents: &'a mut BTreeSet<String>,
}

impl IdentUseVisitor<'_> {
    fn collect_tokens(&mut self, stream: &proc_macro2::TokenStream) {
        for tt in stream.clone() {
            match tt {
                TokenTree::Ident(id) => {
                    self.idents.insert(id.to_string());
                }
                TokenTree::Group(g) => self.collect_tokens(&g.stream()),
                TokenTree::Literal(lit) => {
                    if let Ok(ls) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into()) {
                        collect_placeholders(&ls.value(), self.idents);
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for IdentUseVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if self.skip_tests && item_is_test_boundary(node) {
            return;
        }
        if self.skip_tests
            && let Item::Use(u) = node
        {
            record_underscore_uses(u, self.underscore_uses);
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if self.skip_tests
            && (super::walk::impl_item_attrs(node).is_some_and(attrs_have_cfg_test)
                || matches!(node, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr)))
        {
            return;
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if self.skip_tests
            && (super::walk::trait_item_attrs(node).is_some_and(attrs_have_cfg_test)
                || matches!(node, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr)))
        {
            return;
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(seg) = node.segments.first() {
            self.idents.insert(seg.ident.to_string());
            if (seg.ident == "super" || seg.ident == "self")
                && let Some(next) = node.segments.get(1)
            {
                self.idents.insert(next.ident.to_string());
            }
        }
        visit::visit_path(self, node);
    }

    fn visit_use_path(&mut self, node: &'ast syn::UsePath) {
        if !self.skip_tests {
            self.idents.insert(node.ident.to_string());
        }
        visit::visit_use_path(self, node);
    }

    fn visit_use_name(&mut self, node: &'ast syn::UseName) {
        if !self.skip_tests {
            self.idents.insert(node.ident.to_string());
        }
    }

    fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
        if !self.skip_tests {
            self.idents.insert(node.ident.to_string());
            self.idents.insert(node.rename.to_string());
        }
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if let syn::Meta::List(list) = &node.meta {
            self.collect_tokens(&list.tokens);
        }
        visit::visit_attribute(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.collect_tokens(&node.tokens);
        visit::visit_macro(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        collect_placeholders(&node.value(), self.idents);
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        if node.colon_token.is_none()
            && let syn::Member::Named(id) = &node.member
        {
            self.idents.insert(id.to_string());
        }
        visit::visit_field_value(self, node);
    }
}

fn collect_placeholders(text: &str, out: &mut BTreeSet<String>) {
    let scrubbed = text.replace("{{", "").replace("}}", "");
    for seg in scrubbed.split('{').skip(1) {
        let arg = seg
            .split('}')
            .next()
            .unwrap_or("")
            .split([':', '.'])
            .next()
            .unwrap_or("")
            .trim();
        if !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            out.insert(arg.to_owned());
        }
    }
}
