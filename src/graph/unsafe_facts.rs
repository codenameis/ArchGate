use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprUnsafe, ForeignItem, ImplItem, Item, Local, Pat, Path, Signature,
    StaticMutability, Stmt, TraitItem, Type, UnOp, Visibility,
};

use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::rules::valid_outer_expect_unsafe_lines;
use super::summary::{LocalAstSummary, UnsafeDocStatus, UnsafeSurfaceFact, UnsafeUsageFact};
use super::walk::{
    classify_item_doc, expr_attrs, expr_clears_stmt, first_attr_line, first_unsafe_item_attr_line,
    foreign_item_attrs, foreign_mod_usage, has_safety_comment_above, impl_usage, item_attrs,
    scan_range_for_safety, static_attr_usage, trait_usage, type_name_of,
};

pub(super) fn extract_unsafe_facts(ast: &syn::File, src: &str, summary: &mut LocalAstSummary) {
    let in_test = attrs_have_cfg_test(&ast.attrs);
    let mut visitor = UnsafeFactVisitor {
        lines: src.lines().collect(),
        file_syms: if in_test {
            FileUnsafeSymbols::default()
        } else {
            collect_file_unsafe_symbols(&ast.items)
        },
        out: CollectedUnsafe::default(),
        current_impl: None,
        current_fn: None,
        raw_ptrs: BTreeSet::new(),
        current_stmt_start: None,
        in_pub_trait: false,
        in_test,
    };
    visitor.visit_file(ast);
    summary.unsafe_usages = visitor.out.usages;
    summary.unsafe_surfaces = visitor.out.surfaces;
    summary.documented_expect_unsafe_lines = visitor.out.documented_expect_unsafe_lines;
}

#[derive(Default)]
struct CollectedUnsafe {
    usages: Vec<UnsafeUsageFact>,
    surfaces: Vec<UnsafeSurfaceFact>,
    documented_expect_unsafe_lines: BTreeSet<usize>,
}

struct FnVisitItem<'a> {
    attrs: &'a [Attribute],
    sig: &'a Signature,
    body: Option<&'a Block>,
    is_pub: bool,
    symbol: &'a str,
}

struct UnsafeFactVisitor<'a> {
    lines: Vec<&'a str>,
    file_syms: FileUnsafeSymbols,
    out: CollectedUnsafe,
    current_impl: Option<String>,
    current_fn: Option<String>,
    raw_ptrs: BTreeSet<String>,
    current_stmt_start: Option<usize>,
    in_pub_trait: bool,
    in_test: bool,
}

impl UnsafeFactVisitor<'_> {
    fn with_expect_scope<F>(&mut self, attrs: &[Attribute], span: (usize, usize), f: F)
    where
        F: FnOnce(&mut Self) -> bool,
    {
        let expect_lines = valid_outer_expect_unsafe_lines(attrs);
        let before = self.out.usages.len();
        let node_doc = f(self);
        if expect_lines.is_empty() {
            return;
        }
        let inner_doc = self
            .out
            .usages
            .get(before..)
            .is_some_and(|s| s.iter().any(usage_is_documented));
        let start = span.0.max(1);
        let test_doc =
            self.in_test && scan_range_for_safety(&self.lines, start, span.1.max(start) + 1);
        if node_doc || inner_doc || test_doc {
            self.out.documented_expect_unsafe_lines.extend(expect_lines);
        }
    }

    fn doc_and_start(&self, attrs: &[Attribute], kw_line: usize) -> (usize, UnsafeDocStatus) {
        let start = first_attr_line(attrs).unwrap_or(kw_line).min(kw_line);
        (start, classify_item_doc(attrs, &self.lines, start, kw_line))
    }

    fn push_usage(
        &mut self,
        usage: UnsafeUsageFact,
        surface_kind: Option<&str>,
        surface_doc: bool,
    ) {
        if let Some(kind) = surface_kind {
            self.out.surfaces.push(UnsafeSurfaceFact {
                kind: kind.to_owned(),
                line: usage.line,
                symbol: usage.symbol.clone(),
                has_safety_doc: surface_doc,
            });
        }
        self.out.usages.push(usage);
    }

    fn visit_fn_like(&mut self, item: &FnVisitItem<'_>) -> bool {
        let before = self.out.usages.len();
        if !self.in_test {
            self.record_fn_unsafe(item);
        }
        let sig_doc = self.out.usages.get(before).is_some_and(usage_is_documented);
        let fn_line = item.sig.fn_token.span.start().line;
        let non_unsafe_doc = self.out.usages.len() == before
            && self.doc_and_start(item.attrs, fn_line).1 != UnsafeDocStatus::Missing;

        let prev_fn = self.current_fn.replace(item.symbol.to_owned());
        let prev_ptrs = std::mem::replace(&mut self.raw_ptrs, raw_ptr_params_from_sig(item.sig));
        let prev_stmt = self.current_stmt_start.take();
        if let Some(block) = item.body {
            self.visit_block(block);
        }
        self.current_stmt_start = prev_stmt;
        self.raw_ptrs = prev_ptrs;
        self.current_fn = prev_fn;
        sig_doc || non_unsafe_doc
    }

    fn record_fn_unsafe(&mut self, item: &FnVisitItem<'_>) {
        let FnVisitItem {
            attrs,
            sig,
            body,
            is_pub,
            symbol,
        } = *item;
        let ident_line = sig.ident.span().start().line;
        let sig_start = sig.fn_token.span.start().line;
        let (attr_start, doc_status) = self.doc_and_start(attrs, sig_start);
        let sig_end = body.map_or_else(
            || sig.span().end().line,
            |b| b.brace_token.span.open().start().line,
        );

        if sig.unsafety.is_some() {
            let direct_ops = body.map_or(0, |block| {
                let ptrs = raw_ptr_params_from_sig(sig);
                count_unsafe_ops_in_block(block, &self.file_syms, &ptrs)
            });
            let fact = UnsafeUsageFact {
                kind: "unsafe_fn".to_owned(),
                line: ident_line,
                span_start: attr_start,
                span_end: sig_end.max(attr_start),
                symbol: symbol.to_owned(),
                doc_status,
                is_pub,
                unsafe_op_count: 0,
                direct_unsafe_ops: direct_ops,
            };
            self.push_usage(
                fact,
                is_pub.then_some("pub_unsafe_fn"),
                doc_status == UnsafeDocStatus::SafetyDocHeader,
            );
        } else if first_unsafe_item_attr_line(attrs).is_some() {
            let fact = UnsafeUsageFact {
                kind: "unsafe_attr".to_owned(),
                line: ident_line,
                span_start: attr_start,
                span_end: sig_end.max(attr_start),
                symbol: symbol.to_owned(),
                doc_status,
                is_pub,
                unsafe_op_count: 0,
                direct_unsafe_ops: 0,
            };
            self.push_usage(
                fact,
                Some("unsafe_attr"),
                doc_status != UnsafeDocStatus::Missing,
            );
        }
    }

    fn record_expr_unsafe(&mut self, expr: &ExprUnsafe) {
        if self.in_test {
            return;
        }
        let unsafe_line = expr.unsafe_token.span.start().line;
        let mut earliest = first_attr_line(&expr.attrs)
            .unwrap_or(unsafe_line)
            .min(unsafe_line);
        if let Some(stmt_start) = self.current_stmt_start {
            earliest = earliest.min(stmt_start);
        }
        let doc_status = if has_safety_comment_above(&self.lines, earliest, unsafe_line) {
            UnsafeDocStatus::SafetyComment
        } else {
            UnsafeDocStatus::Missing
        };
        let symbol = self
            .current_fn
            .clone()
            .or_else(|| self.current_impl.clone())
            .unwrap_or_else(|| "<top>".to_owned());
        let fact = UnsafeUsageFact {
            kind: "unsafe_block".to_owned(),
            line: unsafe_line,
            span_start: earliest,
            span_end: expr.block.brace_token.span.close().end().line.max(earliest),
            symbol,
            doc_status,
            is_pub: false,
            unsafe_op_count: count_unsafe_ops_in_block(
                &expr.block,
                &self.file_syms,
                &self.raw_ptrs,
            ),
            direct_unsafe_ops: 0,
        };
        self.push_usage(fact, None, false);
    }
}

impl<'ast> Visit<'ast> for UnsafeFactVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = item_attrs(node).unwrap_or(&[]);
        let prev_test = self.in_test;
        self.in_test |= attrs_have_cfg_test(attrs)
            || matches!(node, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr));

        if let Item::Mod(m) = node {
            let prev_impl = self.current_impl.take();
            let prev_fn = self.current_fn.take();
            let prev_trait = std::mem::replace(&mut self.in_pub_trait, false);
            visit::visit_item_mod(self, m);
            self.in_pub_trait = prev_trait;
            self.current_fn = prev_fn;
            self.current_impl = prev_impl;
            self.in_test = prev_test;
            return;
        }

        let span = (node.span().start().line, node.span().end().line);
        self.with_expect_scope(attrs, span, |s| match node {
            Item::Fn(f) => s.visit_fn_like(&FnVisitItem {
                attrs: &f.attrs,
                sig: &f.sig,
                body: Some(&f.block),
                is_pub: matches!(f.vis, Visibility::Public(_)),
                symbol: &f.sig.ident.to_string(),
            }),
            Item::Trait(tr) => {
                let mut td = false;
                if !s.in_test
                    && let Some(fact) = trait_usage(tr, &s.lines)
                {
                    td = usage_is_documented(&fact);
                    let pub_kind = fact.is_pub.then_some("pub_unsafe_trait");
                    let hdr = fact.doc_status == UnsafeDocStatus::SafetyDocHeader;
                    s.push_usage(fact, pub_kind, hdr);
                }
                let prev =
                    std::mem::replace(&mut s.in_pub_trait, matches!(tr.vis, Visibility::Public(_)));
                visit::visit_item_trait(s, tr);
                s.in_pub_trait = prev;
                td
            }
            Item::Impl(imp) => visit_impl_item_with(s, imp),
            Item::ForeignMod(fm) => {
                let mut fd = false;
                if !s.in_test {
                    let fact = foreign_mod_usage(fm, &s.lines);
                    fd = usage_is_documented(&fact);
                    s.push_usage(fact, Some("extern_block"), fd);
                }
                visit::visit_item_foreign_mod(s, fm);
                fd
            }
            Item::Static(st) => visit_static_item_with(s, st),
            _ => {
                visit::visit_item(s, node);
                false
            }
        });
        self.in_test = prev_test;
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let ImplItem::Fn(f) = node else {
            visit::visit_impl_item(self, node);
            return;
        };
        let prev_test = self.in_test;
        self.in_test |= attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr);
        let span = (node.span().start().line, node.span().end().line);
        self.with_expect_scope(&f.attrs, span, |s| {
            let name = f.sig.ident.to_string();
            let sym = s
                .current_impl
                .as_deref()
                .map_or_else(|| name.clone(), |o| format!("{o}::{name}"));
            s.visit_fn_like(&FnVisitItem {
                attrs: &f.attrs,
                sig: &f.sig,
                body: Some(&f.block),
                is_pub: matches!(f.vis, Visibility::Public(_)),
                symbol: &sym,
            })
        });
        self.in_test = prev_test;
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        let TraitItem::Fn(f) = node else {
            visit::visit_trait_item(self, node);
            return;
        };
        let prev_test = self.in_test;
        self.in_test |= attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr);
        let span = (node.span().start().line, node.span().end().line);
        self.with_expect_scope(&f.attrs, span, |s| {
            s.visit_fn_like(&FnVisitItem {
                attrs: &f.attrs,
                sig: &f.sig,
                body: f.default.as_ref(),
                is_pub: s.in_pub_trait,
                symbol: &f.sig.ident.to_string(),
            })
        });
        self.in_test = prev_test;
    }

    fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
        let attrs = foreign_item_attrs(node);
        let item_line = node.span().start().line;
        self.with_expect_scope(attrs, (item_line, node.span().end().line), |s| {
            let ok = s.doc_and_start(attrs, item_line).1 != UnsafeDocStatus::Missing;
            visit::visit_foreign_item(s, node);
            ok
        });
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        let prev_stmt = self.current_stmt_start;
        let stmt_start = match node {
            Stmt::Local(l) => first_attr_line(&l.attrs)
                .unwrap_or_else(|| l.let_token.span.start().line)
                .min(l.let_token.span.start().line),
            _ => node.span().start().line,
        };
        self.current_stmt_start = Some(stmt_start);
        if let Stmt::Local(local) = node {
            let span = (local.span().start().line, local.span().end().line);
            let let_line = local.let_token.span.start().line;
            self.with_expect_scope(&local.attrs, span, |s| {
                let doc = has_safety_comment_above(&s.lines, stmt_start, let_line);
                visit::visit_local(s, local);
                if let Some(name) = raw_ptr_binding_from_local(local, &s.raw_ptrs) {
                    s.raw_ptrs.insert(name);
                }
                doc
            });
        } else {
            visit::visit_stmt(self, node);
        }
        self.current_stmt_start = prev_stmt;
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        let attrs = expr_attrs(node);
        let prev_test = self.in_test;
        self.in_test |= attrs_have_cfg_test(attrs);
        let node_start = node.span().start().line;
        let attr_start = first_attr_line(attrs).unwrap_or(node_start).min(node_start);
        self.with_expect_scope(attrs, (node_start, node.span().end().line), |s| {
            let mut doc =
                !attrs.is_empty() && has_safety_comment_above(&s.lines, attr_start, node_start);
            let clears_stmt = expr_clears_stmt(node);
            let saves_ptrs = matches!(node, Expr::Unsafe(_) | Expr::Block(_));
            if let Expr::Unsafe(eu) = node {
                let before = s.out.usages.len();
                s.record_expr_unsafe(eu);
                doc |= s.out.usages.get(before).is_some_and(usage_is_documented);
            }
            let prev_stmt = if clears_stmt {
                s.current_stmt_start.take()
            } else {
                s.current_stmt_start
            };
            let ptr_snapshot = saves_ptrs.then(|| s.raw_ptrs.clone());
            visit::visit_expr(s, node);
            if let Some(ptrs) = ptr_snapshot {
                s.raw_ptrs = ptrs;
            }
            s.current_stmt_start = prev_stmt;
            doc
        });
        self.in_test = prev_test;
    }
}

fn visit_impl_item_with(vis: &mut UnsafeFactVisitor<'_>, imp: &syn::ItemImpl) -> bool {
    let owner = type_name_of(&imp.self_ty);
    let mut impl_doc = false;
    if !vis.in_test
        && let Some(fact) = impl_usage(imp, &vis.lines, &owner)
    {
        impl_doc = usage_is_documented(&fact);
        vis.push_usage(fact, None, false);
    }
    let prev_impl = vis.current_impl.replace(owner);
    visit::visit_item_impl(vis, imp);
    vis.current_impl = prev_impl;
    impl_doc
}

fn visit_static_item_with(vis: &mut UnsafeFactVisitor<'_>, st: &syn::ItemStatic) -> bool {
    let mut documented = false;
    if !vis.in_test
        && let Some(fact) = static_attr_usage(st, &vis.lines)
    {
        documented = usage_is_documented(&fact);
        vis.push_usage(fact, Some("unsafe_attr"), documented);
    }
    visit::visit_item_static(vis, st);
    documented
}

fn usage_is_documented(usage: &UnsafeUsageFact) -> bool {
    if usage.is_pub && matches!(usage.kind.as_str(), "unsafe_fn" | "unsafe_trait") {
        usage.doc_status == UnsafeDocStatus::SafetyDocHeader
    } else {
        usage.doc_status != UnsafeDocStatus::Missing
    }
}

const UNSAFE_FNS: &str = "transmute transmute_copy zeroed assume_init assume_init_read assume_init_drop assume_init_mut assume_init_ref from_raw_parts from_raw_parts_mut set_len drop_in_place write_bytes from_raw from_raw_in offset_from sub_ptr from_utf8_unchecked from_utf8_unchecked_mut";
const PTR_FNS: &str = "read write copy swap replace swap_nonoverlapping";
const PTR_METHODS: &str =
    "read write as_ref as_mut as_uninit_ref as_uninit_mut offset add sub replace swap";
const RAW_METHODS: &str = "set_len assume_init assume_init_read assume_init_drop assume_init_mut assume_init_ref byte_offset byte_add byte_sub drop_in_place";

#[derive(Default)]
struct FileUnsafeSymbols {
    unsafe_free_fns: BTreeSet<String>,
    unsafe_methods: BTreeSet<String>,
    mut_statics: BTreeSet<String>,
}

fn collect_file_unsafe_symbols(items: &[Item]) -> FileUnsafeSymbols {
    let mut out = FileUnsafeSymbols::default();
    collect_items_unsafe_symbols(items, &mut out);
    out
}

fn collect_items_unsafe_symbols(items: &[Item], out: &mut FileUnsafeSymbols) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_items_unsafe_symbols(inner, out);
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) && f.sig.unsafety.is_some() => {
                out.unsafe_free_fns.insert(f.sig.ident.to_string());
            }
            Item::Static(s)
                if !attrs_have_cfg_test(&s.attrs)
                    && matches!(s.mutability, StaticMutability::Mut(_)) =>
            {
                out.mut_statics.insert(s.ident.to_string());
            }
            Item::ForeignMod(fm) if !attrs_have_cfg_test(&fm.attrs) => {
                collect_foreign_mod_symbols(&fm.items, out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                collect_impl_unsafe_methods(&imp.items, out);
            }
            Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
                collect_trait_unsafe_methods(&tr.items, out);
            }
            _ => {}
        }
    }
}

fn collect_foreign_mod_symbols(items: &[ForeignItem], out: &mut FileUnsafeSymbols) {
    for fi in items {
        if let ForeignItem::Fn(f) = fi {
            out.unsafe_free_fns.insert(f.sig.ident.to_string());
        } else if let ForeignItem::Static(s) = fi
            && matches!(s.mutability, StaticMutability::Mut(_))
        {
            out.mut_statics.insert(s.ident.to_string());
        }
    }
}

fn collect_impl_unsafe_methods(items: &[ImplItem], out: &mut FileUnsafeSymbols) {
    for ii in items {
        if let ImplItem::Fn(f) = ii
            && f.sig.unsafety.is_some()
        {
            out.unsafe_methods.insert(f.sig.ident.to_string());
        }
    }
}

fn collect_trait_unsafe_methods(items: &[TraitItem], out: &mut FileUnsafeSymbols) {
    for ti in items {
        if let TraitItem::Fn(f) = ti
            && f.sig.unsafety.is_some()
        {
            out.unsafe_methods.insert(f.sig.ident.to_string());
        }
    }
}

fn raw_ptr_params_from_sig(sig: &Signature) -> BTreeSet<String> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) if matches!(&*pt.ty, Type::Ptr(_)) => match &*pt.pat {
                Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn raw_ptr_binding_from_local(local: &Local, raw_ptrs: &BTreeSet<String>) -> Option<String> {
    let name = match &local.pat {
        Pat::Ident(pi) => pi.ident.to_string(),
        Pat::Type(pt) if matches!(&*pt.ty, Type::Ptr(_)) => match &*pt.pat {
            Pat::Ident(pi) => return Some(pi.ident.to_string()),
            _ => return None,
        },
        _ => return None,
    };
    local
        .init
        .as_ref()
        .filter(|init| expr_is_raw_ptr(&init.expr, raw_ptrs))
        .map(|_| name)
}

fn count_unsafe_ops_in_block(
    block: &Block,
    file_syms: &FileUnsafeSymbols,
    outer_ptrs: &BTreeSet<String>,
) -> usize {
    let mut counter = UnsafeOpCounter {
        file_syms,
        raw_ptrs: outer_ptrs.clone(),
        count: 0,
    };
    counter.visit_block(block);
    counter.count
}

struct UnsafeOpCounter<'a> {
    file_syms: &'a FileUnsafeSymbols,
    raw_ptrs: BTreeSet<String>,
    count: usize,
}

impl<'ast> Visit<'ast> for UnsafeOpCounter<'_> {
    fn visit_item(&mut self, _node: &'ast Item) {}

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        match node {
            Stmt::Local(local) => {
                visit::visit_local(self, local);
                if let Some(name) = raw_ptr_binding_from_local(local, &self.raw_ptrs) {
                    self.raw_ptrs.insert(name);
                }
            }
            Stmt::Macro(sm) if is_asm_macro(&sm.mac.path) => self.count += 1,
            _ => visit::visit_stmt(self, node),
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Unsafe(_) | Expr::Closure(_) => {}
            Expr::Block(eb) => {
                let saved = self.raw_ptrs.clone();
                visit::visit_expr_block(self, eb);
                self.raw_ptrs = saved;
            }
            Expr::Unary(u) => {
                if matches!(u.op, UnOp::Deref(_)) && expr_is_raw_ptr(&u.expr, &self.raw_ptrs) {
                    self.count += 1;
                }
                visit::visit_expr_unary(self, u);
            }
            Expr::Call(call) => {
                if is_unsafe_call(call, self.file_syms) {
                    self.count += 1;
                }
                visit::visit_expr_call(self, call);
            }
            Expr::MethodCall(mc) => {
                if is_unsafe_method_call(mc, self.file_syms, &self.raw_ptrs) {
                    self.count += 1;
                }
                visit::visit_expr_method_call(self, mc);
            }
            Expr::Path(ep) => {
                if ep.path.segments.len() == 1
                    && ep
                        .path
                        .segments
                        .first()
                        .is_some_and(|s| self.file_syms.mut_statics.contains(&s.ident.to_string()))
                {
                    self.count += 1;
                }
            }
            Expr::Macro(em) if is_asm_macro(&em.mac.path) => self.count += 1,
            _ => visit::visit_expr(self, node),
        }
    }
}

fn unwrap_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn expr_is_raw_ptr(expr: &Expr, raw_ptrs: &BTreeSet<String>) -> bool {
    match unwrap_parens(expr) {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .filter(|_| ep.path.segments.len() == 1)
            .is_some_and(|s| raw_ptrs.contains(&s.ident.to_string())),
        Expr::Cast(ec) => matches!(&*ec.ty, Type::Ptr(_)),
        Expr::RawAddr(_) => true,
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "as_ptr"
                | "as_mut_ptr"
                | "cast"
                | "cast_const"
                | "cast_mut"
                | "add"
                | "sub"
                | "offset"
                | "byte_add"
                | "byte_sub"
                | "byte_offset"
                | "wrapping_add"
                | "wrapping_sub"
                | "wrapping_offset"
        ),
        Expr::Call(call) => {
            if let Expr::Path(ep) = &*call.func
                && let Some(last) = ep.path.segments.last()
            {
                let is_ptr = ep
                    .path
                    .segments
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|p| matches!(p.ident.to_string().as_str(), "ptr" | "NonNull"));
                return is_ptr
                    && matches!(
                        last.ident.to_string().as_str(),
                        "null"
                            | "null_mut"
                            | "dangling"
                            | "dangling_mut"
                            | "from_ref"
                            | "from_mut"
                            | "without_provenance"
                            | "without_provenance_mut"
                    );
            }
            false
        }
        Expr::Macro(em) => em
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "addr_of" | "addr_of_mut")),
        _ => false,
    }
}

fn has_unsafe_op_suffix(name: &str) -> bool {
    name.ends_with("_unchecked")
        || name.ends_with("_unchecked_mut")
        || name.ends_with("_volatile")
        || name.ends_with("_unaligned")
        || name.ends_with("_nonoverlapping")
}

fn is_unsafe_call(call: &syn::ExprCall, file_syms: &FileUnsafeSymbols) -> bool {
    let Expr::Path(ep) = &*call.func else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if UNSAFE_FNS.split(' ').any(|k| k == name) || has_unsafe_op_suffix(&name) {
        return true;
    }
    let prev = ep
        .path
        .segments
        .iter()
        .rev()
        .nth(1)
        .map(|s| s.ident.to_string());
    if prev.as_deref() == Some("ptr") && PTR_FNS.split(' ').any(|k| k == name) {
        return true;
    }
    let local_ns =
        ep.path.segments.len() == 1
            || ep.path.segments.first().is_some_and(|s| {
                matches!(s.ident.to_string().as_str(), "self" | "super" | "crate")
            });
    local_ns && file_syms.unsafe_free_fns.contains(&name)
}

fn is_unsafe_method_call(
    mc: &syn::ExprMethodCall,
    file_syms: &FileUnsafeSymbols,
    raw_ptrs: &BTreeSet<String>,
) -> bool {
    let method = mc.method.to_string();
    if RAW_METHODS.split(' ').any(|k| k == method) || has_unsafe_op_suffix(&method) {
        return true;
    }
    (PTR_METHODS.split(' ').any(|k| k == method) && expr_is_raw_ptr(&mc.receiver, raw_ptrs))
        || file_syms.unsafe_methods.contains(&method)
}

fn is_asm_macro(path: &Path) -> bool {
    path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "asm" | "naked_asm" | "global_asm"
        )
    })
}
