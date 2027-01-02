use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, Lit, Stmt, TraitItem};

use super::module_facts::{item_is_test_boundary, walk_use_tree};
use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::LocalAstSummary;

const BACKSLASH_CHAR: char = '\\';
const SLASH_CHAR: char = '/';
const FLAG_SEP_REPLACE: u8 = 1 << 0;
const FLAG_BS: u8 = 1 << 1;
const FLAG_SLASH: u8 = 1 << 2;
const FLAG_DQUOTE: u8 = 1 << 3;
const FLAG_SQUOTE: u8 = 1 << 4;
const MATRIX_ALL_MASK: u8 = FLAG_BS | FLAG_SLASH | FLAG_DQUOTE | FLAG_SQUOTE;

pub(super) fn extract_lexer_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    let mut mods = BTreeSet::new();
    let mut has_matrix = false;
    scan_test_items(&ast.items, &BTreeMap::new(), &mut mods, &mut has_matrix);
    summary.has_metamorphic_matrix_test = has_matrix;
    summary.test_imported_modules = mods.into_iter().collect();

    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let mut lex_visitor = SecurityLexerVisitor::default();
    lex_visitor.visit_file(ast);
    summary.security_lexer_line = lex_visitor.matched_line;
}

#[derive(Default)]
struct SecurityLexerVisitor {
    loop_depth: usize,
    fn_bs_line: Option<usize>,
    fn_has_norm: bool,
    matched_line: Option<usize>,
}

impl SecurityLexerVisitor {
    fn record_bs_line(&mut self, line: usize) {
        if self.fn_bs_line.is_none() && line > 0 {
            self.fn_bs_line = Some(line);
        }
    }

    fn visit_fn_body(&mut self, block: &syn::Block) {
        let prev = (self.loop_depth, self.fn_bs_line, self.fn_has_norm);
        self.loop_depth = 0;
        self.fn_bs_line = None;
        self.fn_has_norm = false;
        visit::visit_block(self, block);
        if self.fn_has_norm && self.fn_bs_line.is_some() {
            self.matched_line = self.matched_line.or(self.fn_bs_line);
        }
        (self.loop_depth, self.fn_bs_line, self.fn_has_norm) = prev;
    }
}

impl<'ast> Visit<'ast> for SecurityLexerVisitor {
    fn visit_item(&mut self, node: &'ast Item) {
        if !item_is_test_boundary(node) {
            visit::visit_item(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.visit_fn_body(&node.block);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let is_test = super::walk::impl_item_attrs(node).is_some_and(attrs_have_cfg_test)
            || matches!(node, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.visit_fn_body(&node.block);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        let is_test = super::walk::trait_item_attrs(node).is_some_and(attrs_have_cfg_test)
            || matches!(node, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(block) = &node.default {
            self.visit_fn_body(block);
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_pat(&node.pat);
        self.visit_expr(&node.expr);
        self.loop_depth += 1;
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        if self.loop_depth > 0 && has_lit_char(BACKSLASH_CHAR, |f| f.visit_expr(&node.cond)) {
            self.record_bs_line(node.cond.span().start().line);
        }
        self.visit_expr(&node.cond);
        self.loop_depth += 1;
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.loop_depth += 1;
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let prev = self.loop_depth;
        self.loop_depth = 0;
        visit::visit_expr_closure(self, node);
        self.loop_depth = prev;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.loop_depth > 0 && has_lit_char(BACKSLASH_CHAR, |f| f.visit_expr(&node.cond)) {
            self.record_bs_line(node.cond.span().start().line);
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if self.loop_depth > 0 {
            for arm in &node.arms {
                if has_lit_char(BACKSLASH_CHAR, |f| f.visit_pat(&arm.pat))
                    || arm
                        .guard
                        .as_ref()
                        .is_some_and(|(_, g)| has_lit_char(BACKSLASH_CHAR, |f| f.visit_expr(g)))
                {
                    self.record_bs_line(arm.pat.span().start().line);
                }
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if self.loop_depth > 0
            && node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "matches")
        {
            let mut found = false;
            scan_stream_lits(&node.mac.tokens, false, &mut |t| {
                found |= t.contains(BACKSLASH_CHAR);
            });
            if found {
                self.record_bs_line(node.mac.path.span().start().line);
            }
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if method == "components" || (method == "replace" && is_sep_replace_args(&node.args)) {
            self.fn_has_norm = true;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = &*node.func
            && ep.path.segments.last().is_some_and(|s| {
                let n = s.ident.to_string();
                n.starts_with("normalize_") && n.contains("path")
            })
        {
            self.fn_has_norm = true;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "ParentDir" | "CurDir"))
        {
            self.fn_has_norm = true;
        }
        visit::visit_expr_path(self, node);
    }
}

type UseBindingMap = BTreeMap<String, Vec<(String, String)>>;

fn scan_test_items(
    items: &[Item],
    outer: &UseBindingMap,
    mods: &mut BTreeSet<(String, String)>,
    has_matrix: &mut bool,
) {
    let mut bindings = outer.clone();
    for item in items {
        if let Item::Use(u) = item {
            record_use_bindings(u, &mut bindings, None);
        }
    }
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    scan_test_items(inner, &bindings, mods, has_matrix);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let mut mv = MatrixBlockVisitor::default();
                mv.visit_block(&f.block);
                let ok_loop = mv.max_loop_depth >= 2
                    || (mv.max_loop_depth >= 1 && (mv.flags & FLAG_SEP_REPLACE) != 0);
                if ok_loop && (mv.flags & MATRIX_ALL_MASK) == MATRIX_ALL_MASK {
                    *has_matrix = true;
                    collect_block_mod_refs(&f.block, &bindings, mods);
                }
                let nested: Vec<Item> = f
                    .block
                    .stmts
                    .iter()
                    .filter_map(|s| match s {
                        Stmt::Item(it) => Some(it.clone()),
                        _ => None,
                    })
                    .collect();
                if !nested.is_empty() {
                    scan_test_items(&nested, &bindings, mods, has_matrix);
                }
            }
            _ => {}
        }
    }
}

fn collect_block_mod_refs(
    block: &syn::Block,
    outer: &UseBindingMap,
    mods: &mut BTreeSet<(String, String)>,
) {
    struct MatrixRefVisitor<'a>(UseBindingMap, &'a mut BTreeSet<(String, String)>);
    impl<'ast> Visit<'ast> for MatrixRefVisitor<'_> {
        fn visit_item(&mut self, node: &'ast Item) {
            if !matches!(node, Item::Use(_)) {
                visit::visit_item(self, node);
            }
        }
        fn visit_stmt(&mut self, node: &'ast Stmt) {
            if !matches!(node, Stmt::Item(Item::Use(_))) {
                visit::visit_stmt(self, node);
            }
        }
        fn visit_block(&mut self, node: &'ast syn::Block) {
            let saved = self.0.clone();
            for stmt in &node.stmts {
                if let Stmt::Item(Item::Use(u)) = stmt {
                    record_use_bindings(u, &mut self.0, Some(self.1));
                }
            }
            visit::visit_block(self, node);
            self.0 = saved;
        }
        fn visit_path(&mut self, node: &'ast syn::Path) {
            if let Some(first) = node.segments.first() {
                let first_str = first.ident.to_string();
                if let Some(pairs) = self.0.get(&first_str) {
                    self.1.extend(pairs.iter().cloned());
                } else if let Some(second) = node.segments.get(1)
                    && !is_non_external_root(&first_str)
                {
                    self.1.insert((first_str, second.ident.to_string()));
                }
            }
            visit::visit_path(self, node);
        }
    }
    MatrixRefVisitor(outer.clone(), mods).visit_block(block);
}

fn record_use_bindings(
    u: &syn::ItemUse,
    map: &mut UseBindingMap,
    mut globs: Option<&mut BTreeSet<(String, String)>>,
) {
    let mut leaves = Vec::new();
    walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
    for leaf in leaves {
        let (Some(first), Some(second)) = (leaf.segments.first(), leaf.segments.get(1)) else {
            continue;
        };
        if is_non_external_root(first) {
            continue;
        }
        if leaf.is_glob {
            if let Some(g) = globs.as_deref_mut() {
                g.insert((first.clone(), second.clone()));
            }
            continue;
        }
        if leaf.alias.as_deref() == Some("_") {
            continue;
        }
        let bound = leaf
            .alias
            .as_deref()
            .or_else(|| leaf.segments.last().map(String::as_str))
            .unwrap_or("");
        if !bound.is_empty() {
            map.entry(bound.to_owned())
                .or_default()
                .push((first.clone(), second.clone()));
        }
    }
}

fn is_non_external_root(seg: &str) -> bool {
    matches!(seg, "super" | "self" | "std" | "core" | "alloc" | "crate")
}

#[derive(Default)]
struct MatrixBlockVisitor {
    cur_loop: usize,
    max_loop_depth: usize,
    flags: u8,
}

impl MatrixBlockVisitor {
    fn record_text(&mut self, text: &str) {
        let pairs = [
            (BACKSLASH_CHAR, FLAG_BS),
            (SLASH_CHAR, FLAG_SLASH),
            ('"', FLAG_DQUOTE),
            ('\'', FLAG_SQUOTE),
        ];
        for (ch, flag) in pairs {
            if text.contains(ch) {
                self.flags |= flag;
            }
        }
    }

    fn scan_tokens(&mut self, stream: &proc_macro2::TokenStream) {
        scan_stream_lits(stream, true, &mut |text| self.record_text(text));
    }
}

impl<'ast> Visit<'ast> for MatrixBlockVisitor {
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.cur_loop += 1;
        self.max_loop_depth = self.max_loop_depth.max(self.cur_loop);
        visit::visit_expr_for_loop(self, node);
        self.cur_loop -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.cur_loop += 1;
        self.max_loop_depth = self.max_loop_depth.max(self.cur_loop);
        visit::visit_expr_while(self, node);
        self.cur_loop -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.cur_loop += 1;
        self.max_loop_depth = self.max_loop_depth.max(self.cur_loop);
        visit::visit_expr_loop(self, node);
        self.cur_loop -= 1;
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == "replace" && is_sep_replace_args(&node.args) {
            self.flags |= FLAG_SEP_REPLACE;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_lit(&mut self, node: &'ast Lit) {
        match node {
            Lit::Str(s) => self.record_text(&s.value()),
            Lit::Char(c) => {
                let mut buf = [0_u8; 4];
                self.record_text(c.value().encode_utf8(&mut buf));
            }
            _ => {}
        }
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.scan_tokens(&node.mac.tokens);
        visit::visit_expr_macro(self, node);
    }
}

fn is_sep_replace_args(args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>) -> bool {
    let (Some(a), Some(b)) = (args.first(), args.get(1)) else {
        return false;
    };
    let has = |e, c| has_lit_char(c, |f| f.visit_expr(e));
    (has(a, BACKSLASH_CHAR) && has(b, SLASH_CHAR)) || (has(a, SLASH_CHAR) && has(b, BACKSLASH_CHAR))
}

struct LitCharFinder {
    target: char,
    found: bool,
}

impl<'ast> Visit<'ast> for LitCharFinder {
    fn visit_lit(&mut self, node: &'ast Lit) {
        match node {
            Lit::Char(c) if c.value() == self.target => self.found = true,
            Lit::Str(s) if s.value().contains(self.target) => self.found = true,
            _ => {}
        }
    }
}

fn has_lit_char(target: char, walk: impl FnOnce(&mut LitCharFinder)) -> bool {
    let mut f = LitCharFinder {
        target,
        found: false,
    };
    walk(&mut f);
    f.found
}

fn scan_stream_lits(
    stream: &proc_macro2::TokenStream,
    include_str: bool,
    on_text: &mut impl FnMut(&str),
) {
    for tt in stream.clone() {
        match tt {
            TokenTree::Group(g) => scan_stream_lits(&g.stream(), include_str, on_text),
            TokenTree::Literal(lit) => {
                let raw = TokenTree::Literal(lit);
                if include_str && let Ok(ls) = syn::parse2::<syn::LitStr>(raw.clone().into()) {
                    on_text(&ls.value());
                } else if let Ok(lc) = syn::parse2::<syn::LitChar>(raw.into()) {
                    let mut buf = [0_u8; 4];
                    on_text(lc.value().encode_utf8(&mut buf));
                }
            }
            _ => {}
        }
    }
}
