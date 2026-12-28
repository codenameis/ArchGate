use std::collections::BTreeMap;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::parse::{ParseStream, Parser};
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ExprMethodCall, ImplItem, Item, Lit, Macro, TraitItem};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::policy::Severity;

const MAX_MILLIS_POLL: u64 = 50;
const MAX_MICROS_POLL: u64 = 50_000;

const CANCEL_UNSAFE_METHODS: [&str; 5] = [
    "read_exact",
    "read_to_end",
    "read_to_string",
    "read_line",
    "write_all",
];
const POLL_WAIT_METHODS: [&str; 8] = [
    "sleep",
    "interval",
    "interval_at",
    "recv_timeout",
    "wait_timeout",
    "wait_timeout_while",
    "wait_for_activity",
    "wait_for_client_readable",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SignalFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub detail: String,
    pub message: String,
}

pub(super) fn inspect_file_signals(file: &str, ast: &syn::File, out: &mut Vec<SignalFinding>) {
    inspect_file_signals_with_consts(file, ast, &BTreeMap::new(), out);
}

pub(super) fn inspect_file_signals_with_consts(
    rel_path: &str,
    ast: &syn::File,
    short_consts: &BTreeMap<String, String>,
    findings: &mut Vec<SignalFinding>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    SignalVisitor {
        file: rel_path,
        loop_depth: 0,
        short_consts,
        findings,
    }
    .visit_file(ast);
}

const fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Error => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    }
}

pub(super) fn sort_signals(findings: &mut [SignalFinding]) {
    findings.sort_by(|a, b| {
        (
            severity_rank(a.severity),
            &a.file,
            a.line,
            &a.rule_id,
            &a.detail,
        )
            .cmp(&(
                severity_rank(b.severity),
                &b.file,
                b.line,
                &b.rule_id,
                &b.detail,
            ))
    });
}

struct SignalVisitor<'a> {
    file: &'a str,
    loop_depth: usize,
    short_consts: &'a BTreeMap<String, String>,
    findings: &'a mut Vec<SignalFinding>,
}

impl SignalVisitor<'_> {
    fn emit(&mut self, rule_id: &str, line: usize, detail: String, message: String) {
        self.findings.push(SignalFinding {
            rule_id: rule_id.to_owned(),
            severity: Severity::Warning,
            file: self.file.to_owned(),
            line,
            detail,
            message,
        });
    }

    fn inspect_poll_call(&mut self, fn_name: &str, args: &[&Expr], line: usize) {
        if self.loop_depth == 0 || !POLL_WAIT_METHODS.contains(&fn_name) {
            return;
        }
        if let Some(kind) = args
            .iter()
            .find_map(|a| short_poll_duration_kind(a, self.short_consts))
        {
            let msg = format!("fixed short-period polling `{fn_name}({kind})` inside loop");
            let detail = format!("{fn_name}({kind})");
            self.emit("PERF-LOOP-001", line, detail, msg);
        }
    }

    fn scan_select_lhs(&mut self, tokens: &[TokenTree]) {
        let mut i = 0_usize;
        while let Some(tt) = tokens.get(i) {
            match tt {
                TokenTree::Group(group) => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    self.scan_select_lhs(&inner);
                    i += 1;
                }
                TokenTree::Punct(p) if p.as_char() == '.' => {
                    if let Some(TokenTree::Ident(ident)) = tokens.get(i + 1) {
                        let method = ident.to_string();
                        if CANCEL_UNSAFE_METHODS.contains(&method.as_str())
                            && is_call_like_next(tokens.get(i + 2))
                        {
                            let msg = format!(
                                "non-cancel-safe `.{method}(...)` polled directly inside `select!` branch"
                            );
                            self.emit(
                                "ASYNC-SELECT-001",
                                ident.span().start().line,
                                method.clone(),
                                msg,
                            );
                        }
                    }
                    i += 1;
                }
                TokenTree::Ident(ident) if ident == "async" => {
                    let block_opt = match (tokens.get(i + 1), tokens.get(i + 2)) {
                        (Some(TokenTree::Group(g)), _) if g.delimiter() == Delimiter::Brace => {
                            Some((g, 2_usize))
                        }
                        (Some(TokenTree::Ident(mv)), Some(TokenTree::Group(g)))
                            if mv == "move" && g.delimiter() == Delimiter::Brace =>
                        {
                            Some((g, 3_usize))
                        }
                        _ => None,
                    };
                    if let Some((brace_group, step)) = block_opt {
                        let inner: Vec<TokenTree> = brace_group.stream().into_iter().collect();
                        if count_awaits_in_tokens(&inner) >= 2 {
                            self.emit("ASYNC-SELECT-001", ident.span().start().line, "multi_await_async_block".to_owned(), "inline `async` block with >=2 `.await` points inside `select!` branch".to_owned());
                        }
                        self.scan_select_lhs(&inner);
                        i += step;
                    } else {
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
    }
}

impl<'ast> Visit<'ast> for SignalVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = match node {
            Item::Mod(m) => m.attrs.as_slice(),
            Item::Fn(f) => f.attrs.as_slice(),
            Item::Impl(imp) => imp.attrs.as_slice(),
            Item::Trait(tr) => tr.attrs.as_slice(),
            _ => &[],
        };
        if attrs_have_cfg_test(attrs) {
            return;
        }
        if let Item::Fn(f) = node {
            if f.attrs.iter().any(is_test_fn_attr) {
                return;
            }
            let prev = self.loop_depth;
            self.loop_depth = 0;
            visit::visit_item_fn(self, f);
            self.loop_depth = prev;
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if matches!(node, ImplItem::Fn(f) if attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr))
        {
            return;
        }
        let prev = self.loop_depth;
        if matches!(node, ImplItem::Fn(_)) {
            self.loop_depth = 0;
        }
        visit::visit_impl_item(self, node);
        self.loop_depth = prev;
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if matches!(node, TraitItem::Fn(f) if attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr))
        {
            return;
        }
        let prev = self.loop_depth;
        if matches!(node, TraitItem::Fn(_)) {
            self.loop_depth = 0;
        }
        visit::visit_trait_item(self, node);
        self.loop_depth = prev;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let prev = self.loop_depth;
        self.loop_depth = 0;
        visit::visit_expr_closure(self, node);
        self.loop_depth = prev;
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_pat(&node.pat);
        self.visit_expr(&node.expr);
        self.loop_depth += 1;
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.loop_depth += 1;
        self.visit_expr(&node.cond);
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.loop_depth += 1;
        self.visit_block(&node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        let line = node.method.span().start().line;
        let front_shift = match (method.as_str(), node.args.first()) {
            ("remove", Some(arg)) if node.args.len() == 1 && is_zero_int_literal(arg) => Some((
                "remove(0)",
                "`remove(0)` front-shift inside loop causes O(N^2) element shifts",
            )),
            ("insert", Some(arg)) if node.args.len() == 2 && is_zero_int_literal(arg) => Some((
                "insert(0)",
                "`insert(0, ...)` front-shift inside loop causes O(N^2) element shifts",
            )),
            _ => None,
        };
        if self.loop_depth > 0
            && let Some((detail, msg)) = front_shift
        {
            self.emit("PERF-LOOP-001", line, detail.to_owned(), msg.to_owned());
        }
        let args: Vec<&Expr> = node.args.iter().collect();
        self.inspect_poll_call(&method, &args, line);
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = &*node.func
            && let Some(last) = ep.path.segments.last()
        {
            let name = last.ident.to_string();
            let args: Vec<&Expr> = node.args.iter().collect();
            self.inspect_poll_call(&name, &args, last.ident.span().start().line);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if self.loop_depth > 0 && is_select_macro(&node.path) {
            let tokens: Vec<TokenTree> = node.tokens.clone().into_iter().collect();
            let mut pos = skip_biased_header(&tokens);
            while pos < tokens.len() {
                let Some(arrow_idx) = find_top_level_arrow(&tokens, pos) else {
                    break;
                };
                if let Some(lhs) = tokens.get(pos..arrow_idx) {
                    self.scan_select_lhs(lhs);
                }
                pos = skip_select_rhs(&tokens, arrow_idx + 2);
            }
        }
        visit::visit_macro(self, node);
    }
}

fn is_select_macro(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|seg| {
        let name = seg.ident.to_string();
        name == "select" || name == "select_biased" || name.ends_with("_select")
    })
}

fn skip_biased_header(tokens: &[TokenTree]) -> usize {
    if let (Some(TokenTree::Ident(id)), Some(TokenTree::Punct(p))) = (tokens.first(), tokens.get(1))
        && id == "biased"
        && p.as_char() == ';'
    {
        return 2;
    }
    0
}

fn find_top_level_arrow(tokens: &[TokenTree], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < tokens.len() {
        if let (Some(TokenTree::Punct(eq)), Some(TokenTree::Punct(gt))) =
            (tokens.get(i), tokens.get(i + 1))
            && eq.as_char() == '='
            && eq.spacing() == proc_macro2::Spacing::Joint
            && gt.as_char() == '>'
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn skip_select_rhs(tokens: &[TokenTree], start: usize) -> usize {
    let Some(tail) = tokens.get(start..) else {
        return tokens.len();
    };
    let consumed = if matches!(
        tail.first(),
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace
    ) {
        1
    } else if let Some(n) = try_consume_block_rhs(tail)
        && !matches!(tokens.get(start + n), Some(TokenTree::Punct(p)) if matches!(p.as_char(), '.' | '?'))
    {
        n
    } else {
        let mut pos = start;
        while let Some(tt) = tokens.get(pos) {
            pos += 1;
            if matches!(tt, TokenTree::Punct(p) if p.as_char() == ',') {
                break;
            }
        }
        return pos;
    };
    let end = start + consumed;
    end + usize::from(matches!(tokens.get(end), Some(TokenTree::Punct(p)) if p.as_char() == ','))
}

fn try_consume_block_rhs(tail: &[TokenTree]) -> Option<usize> {
    let stream: TokenStream = tail.iter().cloned().collect();
    let parser = |input: ParseStream<'_>| -> syn::Result<usize> {
        if input.peek(syn::Lifetime) {
            drop(input.parse::<syn::Lifetime>()?);
            let _ = input.parse::<syn::Token![:]>()?;
        }
        let kw = input.fork().parse::<syn::Ident>().map(|i| i.to_string());
        match kw.as_deref() {
            Ok("if") => drop(input.parse::<syn::ExprIf>()?),
            Ok("match") => drop(input.parse::<syn::ExprMatch>()?),
            Ok("loop") => drop(input.parse::<syn::ExprLoop>()?),
            Ok("while") => drop(input.parse::<syn::ExprWhile>()?),
            Ok("for") => drop(input.parse::<syn::ExprForLoop>()?),
            Ok("async") => drop(input.parse::<syn::ExprAsync>()?),
            Ok("unsafe") => drop(input.parse::<syn::ExprUnsafe>()?),
            _ => drop(input.parse::<syn::ExprBlock>()?),
        }
        let rem = input.cursor().token_stream().into_iter().count();
        Ok(tail.len().saturating_sub(rem))
    };
    parser.parse2(stream).ok()
}

fn is_call_like_next(next: Option<&TokenTree>) -> bool {
    matches!(next, Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        || matches!(next, Some(TokenTree::Punct(p)) if p.as_char() == ':')
}

fn count_awaits_in_tokens(tokens: &[TokenTree]) -> usize {
    tokens
        .iter()
        .enumerate()
        .map(|(idx, tt)| match tt {
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                count_awaits_in_tokens(&inner)
            }
            TokenTree::Punct(p)
                if p.as_char() == '.'
                    && matches!(tokens.get(idx + 1), Some(TokenTree::Ident(id)) if id == "await") =>
            {
                1
            }
            _ => 0,
        })
        .sum()
}

fn is_zero_int_literal(expr: &Expr) -> bool {
    matches!(unwrap_parens_and_groups(expr), Expr::Lit(lit) if matches!(&lit.lit, Lit::Int(i) if i.base10_parse::<u64>().ok() == Some(0)))
}

fn short_poll_duration_kind(
    expr: &Expr,
    short_consts: &BTreeMap<String, String>,
) -> Option<String> {
    let inner = unwrap_parens_and_groups(expr);
    if let Expr::Path(ep) = inner
        && let Some(kind) = ep
            .path
            .get_ident()
            .and_then(|id| short_consts.get(&id.to_string()))
    {
        return Some(kind.clone());
    }
    let Expr::Call(call) = inner else { return None };
    let Expr::Path(ep) = &*call.func else {
        return None;
    };
    let last = ep.path.segments.last()?.ident.to_string();
    let Expr::Lit(lit) = unwrap_parens_and_groups(call.args.first()?) else {
        return None;
    };
    let Lit::Int(int_lit) = &lit.lit else {
        return None;
    };
    match (last.as_str(), int_lit.base10_parse::<u64>().ok()?) {
        ("from_millis", 1..=MAX_MILLIS_POLL) => Some("from_millis".to_owned()),
        ("from_micros", 1..=MAX_MICROS_POLL) => Some("from_micros".to_owned()),
        _ => None,
    }
}

fn unwrap_parens_and_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SignalFinding, inspect_file_signals, sort_signals};
    use crate::graph::{WorkspaceGraph, analyze_workspace};
    use crate::policy::FileRole;
    use crate::workspace::WorkspacePaths;
    use std::collections::BTreeSet;
    use std::path::Path;
    use tempfile::TempDir;

    fn analyze_signals(
        root: &Path,
        graph: &WorkspaceGraph,
        scope_files: Option<&BTreeSet<String>>,
    ) -> Vec<SignalFinding> {
        let mut findings = Vec::new();
        for (rel_path, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod || scope_files.is_some_and(|s| !s.contains(rel_path))
            {
                continue;
            }
            if let Ok(src) = std::fs::read_to_string(root.join(rel_path))
                && let Ok(ast) = syn::parse_file(&src)
            {
                inspect_file_signals(rel_path, &ast, &mut findings);
            }
        }
        sort_signals(&mut findings);
        findings
    }

    #[test]
    fn w1_signals_while_polling_and_comma_omitted_select_block_arms() {
        let src = r"
pub async fn poll_and_select(running: bool) {
    while running {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        tokio::select! {
            _ = a() => if running { work(); } else { idle(); }
            _ = b() => match 1 { 1 => {} _ => {} }
            _ = c() => for _ in 0..1 { work(); }
            _ = d() => 'blk: loop { break 'blk; }
            _ = async { ok().await }.await,
            _ = reader.read_exact(&mut buf) => { writer.write_all(&buf).await; }
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
}
";
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"sig_w1\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let graph = analyze_workspace(&paths).unwrap();
        let findings = analyze_signals(&paths.root, &graph, None);
        let pairs: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.detail.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("PERF-LOOP-001", "sleep(from_millis)"),
                ("ASYNC-SELECT-001", "read_exact"),
            ]
        );
    }
}
