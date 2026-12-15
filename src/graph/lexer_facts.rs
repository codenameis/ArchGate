use std::collections::BTreeSet;

use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, Lit, Pat, TraitItem};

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
    let mut test_scanner = TestFileScanner {
        mods: BTreeSet::new(),
        has_matrix: false,
    };
    test_scanner.visit_file(ast);
    summary.has_metamorphic_matrix_test = test_scanner.has_matrix;
    summary.test_imported_modules = test_scanner.mods.into_iter().collect();

    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let mut lex_visitor = SecurityLexerVisitor::default();
    lex_visitor.visit_file(ast);
    if lex_visitor.has_norm_indicator {
        summary.security_lexer_line = lex_visitor.bs_loop_line;
    }
}

#[derive(Default)]
struct SecurityLexerVisitor {
    loop_depth: usize,
    bs_loop_line: Option<usize>,
    has_norm_indicator: bool,
}

impl SecurityLexerVisitor {
    fn record_bs_line(&mut self, line: usize) {
        if self.bs_loop_line.is_none() && line > 0 {
            self.bs_loop_line = Some(line);
        }
    }
}

impl<'ast> Visit<'ast> for SecurityLexerVisitor {
    fn visit_item(&mut self, node: &'ast Item) {
        if !item_is_test_boundary(node) {
            visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let is_test = super::walk::impl_item_attrs(node).is_some_and(attrs_have_cfg_test)
            || matches!(node, ImplItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        let is_test = super::walk::trait_item_attrs(node).is_some_and(attrs_have_cfg_test)
            || matches!(node, TraitItem::Fn(f) if f.attrs.iter().any(is_test_fn_attr));
        if !is_test {
            visit::visit_trait_item(self, node);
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
        if self.loop_depth > 0 && expr_has_char(&node.cond, BACKSLASH_CHAR) {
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
        if self.loop_depth > 0 && expr_has_char(&node.cond, BACKSLASH_CHAR) {
            self.record_bs_line(node.cond.span().start().line);
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if self.loop_depth > 0 {
            for arm in &node.arms {
                if pat_has_char(&arm.pat, BACKSLASH_CHAR)
                    || arm
                        .guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_has_char(g, BACKSLASH_CHAR))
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
            && tokens_have_char_lit(&node.mac.tokens, BACKSLASH_CHAR)
        {
            self.record_bs_line(node.mac.path.span().start().line);
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if method == "components" || (method == "replace" && is_sep_replace_args(&node.args)) {
            self.has_norm_indicator = true;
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
            self.has_norm_indicator = true;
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
            self.has_norm_indicator = true;
        }
        visit::visit_expr_path(self, node);
    }
}

struct TestFileScanner {
    mods: BTreeSet<String>,
    has_matrix: bool,
}

impl<'ast> Visit<'ast> for TestFileScanner {
    fn visit_item(&mut self, node: &'ast Item) {
        match node {
            Item::Use(u) => {
                let mut leaves = Vec::new();
                walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
                for leaf in leaves {
                    if let (Some(first), Some(second)) =
                        (leaf.segments.first(), leaf.segments.get(1))
                        && !matches!(first.as_str(), "super" | "self" | "std" | "core" | "alloc")
                    {
                        self.mods.insert(second.clone());
                    }
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                if !self.has_matrix {
                    let mut visitor = MatrixBlockVisitor::default();
                    visitor.visit_block(&f.block);
                    let has_loop = visitor.max_loop_depth >= 2
                        || (visitor.max_loop_depth >= 1 && (visitor.flags & FLAG_SEP_REPLACE) != 0);
                    self.has_matrix =
                        has_loop && (visitor.flags & MATRIX_ALL_MASK) == MATRIX_ALL_MASK;
                }
                visit::visit_item_fn(self, f);
            }
            _ => visit::visit_item(self, node),
        }
    }
}

#[derive(Default)]
struct MatrixBlockVisitor {
    cur_loop: usize,
    max_loop_depth: usize,
    flags: u8,
}

impl MatrixBlockVisitor {
    fn record_text(&mut self, text: &str) {
        if text.contains(BACKSLASH_CHAR) {
            self.flags |= FLAG_BS;
        }
        if text.contains(SLASH_CHAR) {
            self.flags |= FLAG_SLASH;
        }
        if text.contains('"') {
            self.flags |= FLAG_DQUOTE;
        }
        if text.contains('\'') {
            self.flags |= FLAG_SQUOTE;
        }
    }

    fn scan_tokens(&mut self, stream: &proc_macro2::TokenStream) {
        for tt in stream.clone() {
            match tt {
                TokenTree::Group(g) => self.scan_tokens(&g.stream()),
                TokenTree::Literal(lit) => {
                    let raw = TokenTree::Literal(lit);
                    if let Ok(ls) = syn::parse2::<syn::LitStr>(raw.clone().into()) {
                        self.record_text(&ls.value());
                    } else if let Ok(lc) = syn::parse2::<syn::LitChar>(raw.into()) {
                        let mut buf = [0_u8; 4];
                        self.record_text(lc.value().encode_utf8(&mut buf));
                    }
                }
                _ => {}
            }
        }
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
    (expr_has_char(a, BACKSLASH_CHAR) && expr_has_char(b, SLASH_CHAR))
        || (expr_has_char(a, SLASH_CHAR) && expr_has_char(b, BACKSLASH_CHAR))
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

fn expr_has_char(expr: &Expr, target: char) -> bool {
    let mut finder = LitCharFinder {
        target,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn pat_has_char(pat: &Pat, target: char) -> bool {
    let mut finder = LitCharFinder {
        target,
        found: false,
    };
    finder.visit_pat(pat);
    finder.found
}

fn tokens_have_char_lit(stream: &proc_macro2::TokenStream, target: char) -> bool {
    for tt in stream.clone() {
        match tt {
            TokenTree::Group(g) if tokens_have_char_lit(&g.stream(), target) => return true,
            TokenTree::Literal(lit) => {
                if let Ok(lc) = syn::parse2::<syn::LitChar>(TokenTree::Literal(lit).into())
                    && lc.value() == target
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}
