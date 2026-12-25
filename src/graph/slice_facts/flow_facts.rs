use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Signature, Stmt};

use super::NumberedCodeSlice;

const OPTION_METHODS: [&str; 44] = [
    "get",
    "get_mut",
    "first",
    "last",
    "next",
    "next_back",
    "parent",
    "file_name",
    "file_stem",
    "extension",
    "strip_prefix",
    "strip_suffix",
    "split_once",
    "rsplit_once",
    "find",
    "rfind",
    "position",
    "rposition",
    "min",
    "max",
    "min_by",
    "max_by",
    "min_by_key",
    "max_by_key",
    "copied",
    "cloned",
    "as_ref",
    "as_deref",
    "as_mut",
    "as_str",
    "as_u64",
    "as_i64",
    "as_f64",
    "as_bool",
    "as_array",
    "as_object",
    "pop",
    "pop_front",
    "pop_back",
    "nth",
    "checked_add",
    "checked_sub",
    "checked_mul",
    "checked_div",
];

const OPTION_ADAPTERS: [&str; 12] = [
    "ok",
    "err",
    "and_then",
    "or_else",
    "filter",
    "flatten",
    "take",
    "transpose",
    "get_ident",
    "require_list",
    "to_str",
    "map",
];

const RESULT_PRODUCERS: [&str; 31] = [
    "parse",
    "try_from",
    "try_into",
    "read",
    "read_to_string",
    "read_to_end",
    "read_exact",
    "write",
    "write_all",
    "open",
    "create",
    "metadata",
    "canonicalize",
    "rename",
    "remove_file",
    "create_dir_all",
    "from_str",
    "from_slice",
    "from_str_radix",
    "from_utf8",
    "to_string",
    "to_vec",
    "output",
    "status",
    "spawn",
    "connect",
    "connect_timeout",
    "var",
    "try_send",
    "recv_timeout",
    "lock",
];

#[must_use]
pub fn is_likely_result_swallow(
    method: &str,
    receiver: &Expr,
    scip_is_result: Option<bool>,
    result_returning_fns: &BTreeSet<String>,
) -> bool {
    if let Some(known) = scip_is_result {
        return known;
    }
    if method == "ok" {
        return true;
    }
    let immediate = immediate_call_name(receiver);
    if let Some(name) = immediate.as_deref() {
        if RESULT_PRODUCERS.contains(&name) || result_returning_fns.contains(name) {
            return true;
        }
        if OPTION_METHODS.contains(&name) || OPTION_ADAPTERS.contains(&name) {
            return false;
        }
    }
    let chain = render_receiver_chain(receiver);
    chain.contains("serde_json::")
        || chain.contains("toml::")
        || chain.contains("std::fs::")
        || chain.contains("std::env::var")
        || chain.contains("env::var")
        || chain.contains("TcpStream::")
        || chain.contains("Command::")
        || chain.contains("::from_str")
        || chain.contains("::try_from")
        || chain.contains(".parse(")
}

#[must_use]
pub fn render_receiver_chain(expr: &Expr) -> String {
    match expr {
        Expr::Path(p) => p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        Expr::Call(c) => {
            let callee = render_receiver_chain(&c.func);
            format!("{callee}(")
        }
        Expr::MethodCall(m) => {
            let base = render_receiver_chain(&m.receiver);
            format!("{base}.{}(", m.method)
        }
        Expr::Field(f) => {
            let member = match &f.member {
                syn::Member::Named(id) => id.to_string(),
                syn::Member::Unnamed(idx) => idx.index.to_string(),
            };
            format!("{}.{}", render_receiver_chain(&f.base), member)
        }
        Expr::Reference(r) => render_receiver_chain(&r.expr),
        Expr::Try(t) => render_receiver_chain(&t.expr),
        _ => String::new(),
    }
}

fn immediate_call_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::MethodCall(m) => Some(m.method.to_string()),
        Expr::Call(c) => match &*c.func {
            Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        },
        Expr::Paren(p) => immediate_call_name(&p.expr),
        Expr::Reference(r) => immediate_call_name(&r.expr),
        _ => None,
    }
}

pub(super) fn compute_param_to_return_connected(sig: &Signature, block: &Block) -> bool {
    let params: BTreeSet<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) => match &*pt.pat {
                syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            syn::FnArg::Receiver(_) => Some("self".to_owned()),
        })
        .collect();
    if params.is_empty() || matches!(sig.output, syn::ReturnType::Default) {
        return false;
    }
    let mut local_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut ret_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    let mut ids = BTreeSet::new();
                    collect_idents(&init.expr, &mut ids);
                    let mut expanded = ids.clone();
                    for id in &ids {
                        if let Some(sub) = local_deps.get(id) {
                            expanded.extend(sub.iter().cloned());
                        }
                    }
                    if let syn::Pat::Ident(pi) = &loc.pat {
                        local_deps.insert(pi.ident.to_string(), expanded);
                    }
                }
            }
            Stmt::Expr(expr, semi) => {
                if semi.is_none() && idx + 1 == block.stmts.len() {
                    collect_idents(expr, &mut ret_ids);
                }
            }
            Stmt::Macro(_) | Stmt::Item(_) => {}
        }
    }
    collect_returns_idents(block, &mut ret_ids);
    let mut reachable = ret_ids.clone();
    for id in &ret_ids {
        if let Some(sub) = local_deps.get(id) {
            reachable.extend(sub.iter().cloned());
        }
    }
    reachable.iter().any(|id| params.contains(id))
}

fn collect_idents(expr: &Expr, out: &mut BTreeSet<String>) {
    struct IdV<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for IdV<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(last) = node.path.segments.last() {
                self.0.insert(last.ident.to_string());
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.0.insert(node.method.to_string());
            visit::visit_expr_method_call(self, node);
        }
    }
    IdV(out).visit_expr(expr);
}

fn collect_returns_idents(block: &Block, out: &mut BTreeSet<String>) {
    struct RetIdV<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for RetIdV<'_> {
        fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
            if let Some(inner) = &node.expr {
                collect_idents(inner, self.0);
            }
        }
        fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}
    }
    RetIdV(out).visit_block(block);
}

#[derive(Clone, Copy)]
pub(super) struct SliceWindow {
    pub(super) fn_start: usize,
    pub(super) fn_end: usize,
    pub(super) target_line: usize,
    pub(super) max_lines: usize,
}

pub(super) fn build_centered_slice(
    rel_path: &str,
    lines: &[&str],
    win: SliceWindow,
) -> NumberedCodeSlice {
    let SliceWindow {
        fn_start,
        fn_end,
        target_line,
        max_lines,
    } = win;
    let total = lines.len().max(1);
    let s = fn_start.max(1).min(total);
    let e = fn_end.min(total).max(s);
    if e.saturating_sub(s) < max_lines {
        return build_slice_range(rel_path, lines, s, e);
    }
    let half = max_lines / 2;
    let clamped_target = target_line.clamp(s, e);
    let win_start = clamped_target.saturating_sub(half).max(s);
    let win_end = (win_start + max_lines.saturating_sub(1)).min(e);
    let adj_start = win_end.saturating_sub(max_lines.saturating_sub(1)).max(s);
    build_slice_range(rel_path, lines, adj_start, win_end)
}

fn build_slice_range(rel_path: &str, lines: &[&str], s: usize, e: usize) -> NumberedCodeSlice {
    let rendered: Vec<String> = (s..=e)
        .filter_map(|ln| lines.get(ln - 1).map(|txt| format!("{ln}: {txt}")))
        .collect();
    let line_count = rendered.len();
    NumberedCodeSlice {
        file: rel_path.to_owned(),
        start_line: s,
        end_line: e,
        line_count,
        numbered_code: rendered.join("\n"),
    }
}

pub(in crate::graph) fn is_mutating_method(m: &str) -> bool {
    matches!(
        m,
        "push" | "pop" | "insert" | "remove" | "clear" | "retain" | "extend" | "swap"
    )
}

pub(super) fn expr_span_line(expr: &Expr) -> usize {
    expr.span().start().line
}
