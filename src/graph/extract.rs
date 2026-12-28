use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ImplItem, Item, TraitItem, Type, UseTree, Visibility};

use super::compute_dual_loc;
use super::rules::{
    analyze_helper_shattering, attrs_have_cfg_test, check_fake_tests, check_ironclad,
    check_prod_test_cheating, is_test_fn_attr,
};
use super::summary::{
    FnSpan, LocalAstSummary, ModDecl, PubStructField, RestrictedPubSymbol, TypeMutSummary, UseEdge,
    UseGlobKind,
};
use super::walk::{impl_item_attrs, item_attrs, trait_item_attrs};

pub fn parse_local_ast_summary(src: &str) -> Result<LocalAstSummary, syn::Error> {
    let ast = syn::parse_file(src)?;
    let mut summary = LocalAstSummary::default();
    (summary.prod_lines, summary.total_lines) = compute_dual_loc(&ast, src);
    let mut mut_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    summary.mod_decls = extract_mod_decls(&ast.items, &mut summary);
    UseEdgeVisitor {
        out: &mut summary.use_edges,
        inline_mod_depth: 0,
    }
    .visit_file(&ast);
    extract_items_info(&ast.items, false, &mut summary, &mut mut_map);
    summary.type_mut_summaries = mut_map
        .into_iter()
        .map(|(type_name, mut_self_methods)| TypeMutSummary {
            type_name,
            mut_self_methods,
        })
        .collect();
    let v = &mut summary.rule_violations;
    v.extend(check_ironclad(&ast));
    v.extend(check_prod_test_cheating(&ast));
    v.extend(check_fake_tests(&ast));
    summary.helper_shattering = analyze_helper_shattering(&ast);
    super::fn_facts::extract_fn_facts(&ast, &mut summary);
    super::module_facts::extract_module_facts(&ast, &mut summary);
    super::lexer_facts::extract_lexer_facts(&ast, &mut summary);
    super::unsafe_facts::extract_unsafe_facts(&ast, src, &mut summary);
    super::evasion_facts::extract_evasion_facts(&ast, &mut summary);
    summary.test_ast_locks = super::test_checks::collect_test_ast_locks(&ast);
    super::v04_facts::extract_v04_facts(&ast, &mut summary);
    super::boundary_facts::extract_boundary_facts(&ast, &mut summary);
    summary.structural_expects =
        super::test_checks::collect_structural_expects(&ast, super::rules::parse_expect_list);
    Ok(summary)
}

fn extract_mod_decls(items: &[Item], summary: &mut LocalAstSummary) -> Vec<ModDecl> {
    let mut decls = Vec::new();
    for item in items {
        if let Item::Mod(m) = item {
            let path_attr = extract_path_attr(&m.attrs);
            if path_attr.is_some() {
                summary.has_path_mod = true;
                summary.path_mod_lines.push(m.ident.span().start().line);
            }
            let children = m
                .content
                .as_ref()
                .map_or_default(|(_, inner)| extract_mod_decls(inner, summary));
            decls.push(ModDecl {
                name: m.ident.to_string(),
                path_attr,
                is_cfg_test: attrs_have_cfg_test(&m.attrs),
                is_inline: m.content.is_some(),
                children,
            });
        }
    }
    decls
}

fn extract_items_info(
    items: &[Item],
    in_test_ctx: bool,
    summary: &mut LocalAstSummary,
    mut_map: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for item in items {
        let attrs = item_attrs(item).unwrap_or(&[]);
        let item_in_test = in_test_ctx || attrs_have_cfg_test(attrs);
        record_restricted_pub(item, summary);
        record_cfg_ident(item, attrs, summary);

        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    extract_items_info(inner, item_in_test, summary, mut_map);
                }
            }
            Item::Fn(f) => {
                let is_test = item_in_test || f.attrs.iter().any(is_test_fn_attr);
                summary.fn_spans.push(FnSpan {
                    name: f.sig.ident.to_string(),
                    start_line: f.sig.ident.span().start().line,
                    end_line: f.block.brace_token.span.close().end().line,
                    is_pub: matches!(f.vis, Visibility::Public(_)),
                    is_test,
                });
            }
            Item::Struct(s) if matches!(s.vis, Visibility::Public(_)) => {
                let struct_name = s.ident.to_string();
                for field in &s.fields {
                    if matches!(field.vis, Visibility::Public(_))
                        && let Some(ident) = &field.ident
                    {
                        summary.pub_struct_pub_fields.push(PubStructField {
                            struct_name: struct_name.clone(),
                            field_name: ident.to_string(),
                            line: ident.span().start().line,
                        });
                    }
                }
            }
            Item::Const(c) if !item_in_test => {
                record_short_const(&c.ident, &c.expr, &mut summary.short_duration_consts);
            }
            Item::Impl(imp) => extract_impl_info(imp, item_in_test, summary, mut_map),
            _ => {}
        }
    }
}

fn record_short_const(ident: &syn::Ident, expr: &Expr, out: &mut BTreeMap<String, String>) {
    let Expr::Call(call) = super::fn_mutation::unwrap_expr(expr) else {
        return;
    };
    if let (Expr::Path(ep), Some(Expr::Lit(lit))) = (
        &*call.func,
        call.args.first().map(super::fn_mutation::unwrap_expr),
    ) && let (Some(seg), syn::Lit::Int(i)) = (ep.path.segments.last(), &lit.lit)
    {
        let kind = match (seg.ident.to_string().as_str(), i.base10_parse::<u64>().ok()) {
            ("from_millis", Some(1..=50)) => "from_millis",
            ("from_micros", Some(1..=50_000)) => "from_micros",
            _ => return,
        };
        out.insert(ident.to_string(), kind.to_owned());
    }
}

fn extract_impl_info(
    imp: &syn::ItemImpl,
    in_test_ctx: bool,
    summary: &mut LocalAstSummary,
    mut_map: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let type_name = type_to_ident_name(&imp.self_ty);
    for ii in &imp.items {
        if let ImplItem::Const(c) = ii
            && !in_test_ctx
            && !attrs_have_cfg_test(&c.attrs)
        {
            record_short_const(&c.ident, &c.expr, &mut summary.short_duration_consts);
        } else if let ImplItem::Fn(f) = ii {
            let full_name = format!("{type_name}::{}", f.sig.ident);
            let line = f.sig.ident.span().start().line;
            record_restricted_vis(&f.vis, &full_name, line, summary);
            let is_test = in_test_ctx || f.attrs.iter().any(is_test_fn_attr);
            summary.fn_spans.push(FnSpan {
                name: full_name,
                start_line: line,
                end_line: f.block.brace_token.span.close().end().line,
                is_pub: matches!(f.vis, Visibility::Public(_)),
                is_test,
            });
            let is_mut_self = f.sig.receiver().is_some_and(|rec| rec.mutability.is_some());
            if is_mut_self {
                mut_map
                    .entry(type_name.clone())
                    .or_default()
                    .insert(f.sig.ident.to_string());
            }
        }
    }
}

struct UseEdgeVisitor<'a> {
    out: &'a mut Vec<UseEdge>,
    inline_mod_depth: usize,
}

impl UseEdgeVisitor<'_> {
    fn record_qualified_path(&mut self, path: &syn::Path) {
        if path.segments.len() < 2 {
            return;
        }
        let Some(first) = path.segments.first().map(|seg| seg.ident.to_string()) else {
            return;
        };
        if path.leading_colon.is_none()
            && !first.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        {
            return;
        }
        let raw_segments: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        let Some(segments) = normalize_inline_super(raw_segments, self.inline_mod_depth) else {
            return;
        };
        push_use_edge(
            segments,
            UseGlobKind::None,
            false,
            path.span().start().line,
            self.out,
        );
    }
}

fn normalize_inline_super(segments: Vec<String>, inline_depth: usize) -> Option<Vec<String>> {
    if inline_depth == 0 || segments.first().map(String::as_str) != Some("super") {
        return Some(segments);
    }
    let hops = segments
        .iter()
        .take_while(|s| s.as_str() == "super")
        .count();
    let tail = segments.get(hops..).unwrap_or(&[]);
    if hops < inline_depth {
        return None;
    }
    if hops == inline_depth {
        if tail.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(1 + tail.len());
        out.push("self".to_owned());
        out.extend(tail.iter().cloned());
        return Some(out);
    }
    Some(segments.get(inline_depth..).unwrap_or(&[]).to_vec())
}

impl<'ast> Visit<'ast> for UseEdgeVisitor<'_> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_file(self, node);
        }
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if attrs_have_cfg_test(item_attrs(node).unwrap_or(&[])) {
            return;
        }
        match node {
            Item::Mod(m) if m.content.is_some() => {
                self.inline_mod_depth += 1;
                visit::visit_item_mod(self, m);
                self.inline_mod_depth = self.inline_mod_depth.saturating_sub(1);
                return;
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => return,
            Item::Use(u) => {
                flatten_use_tree(
                    &u.tree,
                    &[],
                    u.use_token.span.start().line,
                    false,
                    self.inline_mod_depth,
                    self.out,
                );
                return;
            }
            Item::Impl(imp) => {
                if let Some((_, trait_path, _)) = &imp.trait_ {
                    self.record_qualified_path(trait_path);
                }
            }
            _ => {}
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let is_test = matches!(node, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test && !attrs_have_cfg_test(impl_item_attrs(node).unwrap_or(&[])) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        let is_test = matches!(node, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test && !attrs_have_cfg_test(trait_item_attrs(node).unwrap_or(&[])) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_local(self, node);
        }
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_field(self, node);
        }
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_variant(self, node);
        }
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if !attrs_have_cfg_test(&node.attrs) {
            self.record_qualified_path(&node.path);
            visit::visit_expr_path(self, node);
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        if !attrs_have_cfg_test(&node.attrs) {
            self.record_qualified_path(&node.path);
            visit::visit_expr_struct(self, node);
        }
    }

    fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
        if !attrs_have_cfg_test(&node.attrs) {
            self.record_qualified_path(&node.path);
            visit::visit_pat_struct(self, node);
        }
    }

    fn visit_pat_tuple_struct(&mut self, node: &'ast syn::PatTupleStruct) {
        if !attrs_have_cfg_test(&node.attrs) {
            self.record_qualified_path(&node.path);
            visit::visit_pat_tuple_struct(self, node);
        }
    }

    fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_expr_block(self, node);
        }
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        self.record_qualified_path(&node.path);
        visit::visit_type_path(self, node);
    }

    fn visit_trait_bound(&mut self, node: &'ast syn::TraitBound) {
        self.record_qualified_path(&node.path);
        visit::visit_trait_bound(self, node);
    }
}

fn flatten_use_tree(
    tree: &UseTree,
    prefix: &[String],
    line: usize,
    in_test_context: bool,
    inline_mod_depth: usize,
    out: &mut Vec<UseEdge>,
) {
    match tree {
        UseTree::Path(p) => {
            let mut next = prefix.to_vec();
            next.push(p.ident.to_string());
            flatten_use_tree(&p.tree, &next, line, in_test_context, inline_mod_depth, out);
        }
        UseTree::Name(n) => {
            let mut segments = prefix.to_vec();
            segments.push(n.ident.to_string());
            if let Some(norm) = normalize_inline_super(segments, inline_mod_depth) {
                push_use_edge(norm, UseGlobKind::None, in_test_context, line, out);
            }
        }
        UseTree::Rename(r) => {
            let mut segments = prefix.to_vec();
            segments.push(r.ident.to_string());
            if let Some(norm) = normalize_inline_super(segments, inline_mod_depth) {
                push_use_edge(norm, UseGlobKind::None, in_test_context, line, out);
            }
        }
        UseTree::Glob(_) => {
            if let Some(norm) = normalize_inline_super(prefix.to_vec(), inline_mod_depth) {
                let is_prelude = norm.iter().any(|s| s == "prelude");
                let kind = if is_prelude {
                    UseGlobKind::Prelude
                } else {
                    UseGlobKind::NonPrelude
                };
                push_use_edge(norm, kind, in_test_context, line, out);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, line, in_test_context, inline_mod_depth, out);
            }
        }
    }
}

fn push_use_edge(
    segments: Vec<String>,
    glob_kind: UseGlobKind,
    in_test_context: bool,
    line: usize,
    out: &mut Vec<UseEdge>,
) {
    let root_segment = segments.first().cloned().unwrap_or_default();
    out.push(UseEdge {
        root_segment,
        segments,
        glob_kind,
        in_test_context,
        line,
    });
}

fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            return Some(s.value());
        }
    }
    None
}

fn record_restricted_pub(item: &Item, summary: &mut LocalAstSummary) {
    let (vis, name, line) = match item {
        Item::Fn(i) => (
            &i.vis,
            i.sig.ident.to_string(),
            i.sig.ident.span().start().line,
        ),
        Item::Struct(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Enum(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Trait(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Type(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Const(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Static(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        Item::Mod(i) => (&i.vis, i.ident.to_string(), i.ident.span().start().line),
        _ => return,
    };
    record_restricted_vis(vis, &name, line, summary);
}

fn record_restricted_vis(vis: &Visibility, name: &str, line: usize, summary: &mut LocalAstSummary) {
    if let Visibility::Restricted(res) = vis {
        let path_str = res
            .path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        summary.restricted_pub_symbols.push(RestrictedPubSymbol {
            name: name.to_owned(),
            scope: format!("pub({path_str})"),
            line,
        });
    }
}

fn record_cfg_ident(item: &Item, attrs: &[Attribute], summary: &mut LocalAstSummary) {
    if !attrs.iter().any(|attr| attr.path().is_ident("cfg")) {
        return;
    }
    let name = match item {
        Item::Fn(i) => Some(i.sig.ident.to_string()),
        Item::Struct(i) => Some(i.ident.to_string()),
        Item::Enum(i) => Some(i.ident.to_string()),
        Item::Trait(i) => Some(i.ident.to_string()),
        Item::Type(i) => Some(i.ident.to_string()),
        Item::Const(i) => Some(i.ident.to_string()),
        Item::Static(i) => Some(i.ident.to_string()),
        Item::Mod(i) => Some(i.ident.to_string()),
        _ => None,
    };
    if let Some(ident) = name {
        summary.inactive_cfg_idents.insert(ident);
    }
}

fn type_to_ident_name(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Unknown".to_owned(), |seg| seg.ident.to_string()),
        Type::Reference(tr) => type_to_ident_name(&tr.elem),
        _ => "Anonymous".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::summary::UseGlobKind;
    use super::parse_local_ast_summary;

    #[test]
    fn extract_summarizes_uses_spans_mutations_visibility_and_cfg() {
        let src = r#"
use std::prelude::rust_2024::*;
use crate::policy::*;
#[path = "custom.rs"]
mod custom;
pub struct Boxed { pub count: usize, secret: usize }
impl Boxed { pub fn bump(&mut self) { self.count += 1; } }
impl Boxed { pub(crate) fn reset(&mut self) { self.secret = 0; } }
#[cfg(unix)]
fn unix_only() {}
"#;
        let summary = parse_local_ast_summary(src).unwrap();
        assert!(summary.has_path_mod);
        assert_eq!(summary.use_edges[0].glob_kind, UseGlobKind::Prelude);
        assert_eq!(summary.use_edges[1].glob_kind, UseGlobKind::NonPrelude);
        assert_eq!(summary.pub_struct_pub_fields.len(), 1);
        assert_eq!(summary.restricted_pub_symbols.len(), 1);
        assert!(summary.inactive_cfg_idents.contains("unix_only"));
        let mut_summary = &summary.type_mut_summaries[0];
        assert!(mut_summary.mut_self_methods.contains("bump"));
        assert!(mut_summary.mut_self_methods.contains("reset"));
    }

    #[test]
    fn w2_extract_skips_cfg_test_and_captures_type_struct_nested_use() {
        let src = r"
pub fn prod_fn(x: crate::a::Ty) -> usize {
    let _ = crate::b::S { v: x.0 };
    {
        use crate::c::Nested;
        std::mem::size_of::<Nested>()
    }
}
#[cfg(test)]
mod tests {
    use crate::forbidden::TestOnly;
    fn make() -> crate::forbidden::TestOnly { crate::forbidden::TestOnly { v: 1 } }
    #[test]
    fn t() { assert_eq!(make().v, 1); }
}
";
        let summary = parse_local_ast_summary(src).unwrap();
        let roots: Vec<String> = summary
            .use_edges
            .iter()
            .filter_map(|e| e.segments.get(1).cloned())
            .collect();
        assert!(
            !roots.iter().any(|r| r == "forbidden"),
            "cfg(test) edge leaked: {roots:?}"
        );
        for expected in ["a", "b", "c"] {
            assert!(
                roots.iter().any(|r| r == expected),
                "missing prod edge `{expected}` in {roots:?}"
            );
        }
    }
}
