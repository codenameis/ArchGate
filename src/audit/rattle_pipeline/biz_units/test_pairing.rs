use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, ExprPath, Item};

use crate::graph::rules::is_test_fn_attr;

const MAX_PAIRED_ASSERTS: usize = 8;
const MAX_ASSERT_LEN: usize = 240;

pub(in crate::audit::rattle_pipeline) struct TestAssertionEntry {
    referenced_idents: BTreeSet<String>,
    assertions: Vec<String>,
}

pub(in crate::audit::rattle_pipeline) fn extract_file_test_entries(
    src: &str,
    out: &mut Vec<TestAssertionEntry>,
) {
    let Ok(ast) = syn::parse_file(src) else {
        return;
    };
    let lines: Vec<&str> = src.lines().collect();
    collect_test_entries(&ast.items, &lines, out);
}

pub(super) fn pair_assertions(
    short_fn: &str,
    inline_tests: &[TestAssertionEntry],
    workspace_tests: &[TestAssertionEntry],
) -> Vec<String> {
    if short_fn.is_empty() {
        return Vec::new();
    }
    let mut paired = Vec::new();
    for stmt in inline_tests
        .iter()
        .chain(workspace_tests)
        .filter(|e| e.referenced_idents.contains(short_fn))
        .flat_map(|e| &e.assertions)
    {
        if !paired.contains(stmt) {
            paired.push(stmt.clone());
            if paired.len() >= MAX_PAIRED_ASSERTS {
                break;
            }
        }
    }
    paired
}

pub(super) fn collect_test_entries(
    items: &[Item],
    lines: &[&str],
    out: &mut Vec<TestAssertionEntry>,
) {
    struct IdentVisitor<'a> {
        lines: &'a [&'a str],
        idents: BTreeSet<String>,
        assertions: Vec<String>,
    }
    impl<'ast> Visit<'ast> for IdentVisitor<'_> {
        fn visit_expr_path(&mut self, n: &'ast ExprPath) {
            if let Some(last) = n.path.segments.last() {
                self.idents.insert(last.ident.to_string());
            }
            visit::visit_expr_path(self, n);
        }
        fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
            self.idents.insert(n.method.to_string());
            visit::visit_expr_method_call(self, n);
        }
        fn visit_macro(&mut self, n: &'ast syn::Macro) {
            collect_token_idents(n.tokens.clone(), &mut self.idents);
            let is_assert = n.path.segments.last().is_some_and(|s| {
                let name = s.ident.to_string();
                name.starts_with("assert") || name.starts_with("debug_assert")
            });
            if is_assert && let Some(stmt) = extract_macro_stmt(self.lines, n) {
                self.assertions.push(stmt);
            }
            visit::visit_macro(self, n);
        }
    }
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_test_entries(inner, lines, out);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let mut v = IdentVisitor {
                    lines,
                    idents: BTreeSet::new(),
                    assertions: Vec::new(),
                };
                v.visit_block(&f.block);
                if !v.assertions.is_empty() {
                    out.push(TestAssertionEntry {
                        referenced_idents: v.idents,
                        assertions: v.assertions,
                    });
                }
            }
            _ => {}
        }
    }
}

fn collect_token_idents(tokens: TokenStream, out: &mut BTreeSet<String>) {
    for tt in tokens {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Group(group) => collect_token_idents(group.stream(), out),
            _ => {}
        }
    }
}

fn extract_macro_stmt(lines: &[&str], mac: &syn::Macro) -> Option<String> {
    let start = mac.path.span().start();
    let end = match &mac.delimiter {
        syn::MacroDelimiter::Paren(p) => p.span.close().end(),
        syn::MacroDelimiter::Brace(b) => b.span.close().end(),
        syn::MacroDelimiter::Bracket(b) => b.span.close().end(),
    };
    if start.line == 0 || end.line < start.line {
        return None;
    }
    let slice_line = |ln: usize| {
        let raw = lines.get(ln.saturating_sub(1))?;
        let from = if ln == start.line { start.column } else { 0 };
        let to = if ln == end.line {
            end.column
        } else {
            usize::MAX
        };
        Some(
            raw.chars()
                .skip(from)
                .take(to.saturating_sub(from))
                .collect::<String>(),
        )
    };
    let mut collapsed: String = (start.line..=end.line.min(lines.len()))
        .filter_map(slice_line)
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        return None;
    }
    collapsed.push(';');
    if collapsed.chars().count() <= MAX_ASSERT_LEN {
        return Some(collapsed);
    }
    let clipped: String = collapsed.chars().take(MAX_ASSERT_LEN).collect();
    Some(format!("{clipped}..."))
}
