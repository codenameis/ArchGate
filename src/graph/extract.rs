use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{Attribute, BinOp, Expr, ImplItem, Item, Type, UseTree, Visibility};

use crate::policy::{
    FnSpan, LocalAstSummary, ModDecl, PubStructField, RestrictedPubSymbol, TypeMutSummary, UseEdge,
    UseGlobKind,
};

use super::rules::{
    analyze_helper_shattering, attrs_have_cfg_test, check_fake_tests, check_ironclad,
    check_prod_test_cheating, is_test_fn_attr,
};
use super::walk::{AstNode, item_attrs, walk_block};

pub fn parse_local_ast_summary(src: &str) -> Result<LocalAstSummary, syn::Error> {
    let ast = syn::parse_file(src)?;
    let mut summary = LocalAstSummary::default();
    let mut mut_map: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();

    summary.mod_decls = extract_mod_decls(&ast.items, &mut summary);
    extract_items_info(&ast.items, false, &mut summary, &mut mut_map);

    summary.type_mut_summaries = mut_map
        .into_iter()
        .map(
            |(type_name, (mut_self_methods, mut_field_accesses))| TypeMutSummary {
                type_name,
                mut_self_methods,
                mut_field_accesses,
            },
        )
        .collect();

    summary.rule_violations.extend(check_ironclad(&ast));
    summary
        .rule_violations
        .extend(check_prod_test_cheating(&ast));
    summary.rule_violations.extend(check_fake_tests(&ast));
    summary.helper_shattering = analyze_helper_shattering(&ast);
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
                .map(|(_, inner)| extract_mod_decls(inner, summary))
                .unwrap_or_default();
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
    mut_map: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    for item in items {
        let attrs = item_attrs(item).unwrap_or(&[]);
        let item_in_test = in_test_ctx || attrs_have_cfg_test(attrs);
        record_restricted_pub(item, summary);
        record_cfg_ident(item, attrs, summary);

        match item {
            Item::Use(u) => flatten_use_tree(
                &u.tree,
                &[],
                u.use_token.span.start().line,
                item_in_test,
                &mut summary.use_edges,
            ),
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
                collect_block_qualified_edges(&f.block, is_test, &mut summary.use_edges);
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
            Item::Impl(imp) => extract_impl_info(imp, item_in_test, summary, mut_map),
            _ => {}
        }
    }
}

fn extract_impl_info(
    imp: &syn::ItemImpl,
    in_test_ctx: bool,
    summary: &mut LocalAstSummary,
    mut_map: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    let type_name = type_to_ident_name(&imp.self_ty);
    for ii in &imp.items {
        if let ImplItem::Fn(f) = ii {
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
            collect_block_qualified_edges(&f.block, is_test, &mut summary.use_edges);
            let is_mut_self = f.sig.receiver().is_some_and(|rec| rec.mutability.is_some());
            if is_mut_self {
                let entry = mut_map.entry(type_name.clone()).or_default();
                entry.0.insert(f.sig.ident.to_string());
                collect_self_field_mutations(&f.block, &mut entry.1);
            }
        }
    }
}

fn collect_self_field_mutations(block: &syn::Block, fields: &mut BTreeSet<String>) {
    walk_block(block, &mut |node| match node {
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
        _ => {}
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

fn collect_block_qualified_edges(
    block: &syn::Block,
    in_test_context: bool,
    out: &mut Vec<UseEdge>,
) {
    for stmt in &block.stmts {
        if let syn::Stmt::Item(Item::Use(u)) = stmt {
            flatten_use_tree(
                &u.tree,
                &[],
                u.use_token.span.start().line,
                in_test_context,
                out,
            );
        }
    }
    walk_block(block, &mut |node| {
        if let AstNode::Expr(Expr::Path(ep)) = node
            && ep.path.segments.len() >= 2
        {
            let segments: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|seg| seg.ident.to_string())
                .collect();
            if matches!(
                segments.first().map(String::as_str),
                Some("crate" | "super" | "self")
            ) {
                let line = ep.path.span().start().line;
                push_use_edge(segments, UseGlobKind::None, in_test_context, line, out);
            }
        }
    });
}

fn flatten_use_tree(
    tree: &UseTree,
    prefix: &[String],
    line: usize,
    in_test_context: bool,
    out: &mut Vec<UseEdge>,
) {
    match tree {
        UseTree::Path(p) => {
            let mut next = prefix.to_vec();
            next.push(p.ident.to_string());
            flatten_use_tree(&p.tree, &next, line, in_test_context, out);
        }
        UseTree::Name(n) => {
            let mut segments = prefix.to_vec();
            segments.push(n.ident.to_string());
            push_use_edge(segments, UseGlobKind::None, in_test_context, line, out);
        }
        UseTree::Rename(r) => {
            let mut segments = prefix.to_vec();
            segments.push(r.ident.to_string());
            push_use_edge(segments, UseGlobKind::None, in_test_context, line, out);
        }
        UseTree::Glob(_) => {
            let is_prelude = prefix.iter().any(|s| s == "prelude");
            let kind = if is_prelude {
                UseGlobKind::Prelude
            } else {
                UseGlobKind::NonPrelude
            };
            push_use_edge(prefix.to_vec(), kind, in_test_context, line, out);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, line, in_test_context, out);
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
    use super::parse_local_ast_summary;
    use crate::policy::UseGlobKind;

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
        assert!(mut_summary.mut_field_accesses.contains("count"));
        assert!(mut_summary.mut_field_accesses.contains("secret"));
    }
}
