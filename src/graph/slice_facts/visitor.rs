use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Stmt};

use super::flow_facts::{expr_span_line, is_likely_result_swallow, is_mutating_method};

pub(super) struct FnFactVisitor<'a> {
    lines: &'a [&'a str],
    scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
    result_returning_fns: &'a BTreeSet<String>,
    pub(super) unsafe_lines: Vec<usize>,
    pub(super) err_swallow_lines: Vec<usize>,
    pub(super) clone_lines: Vec<usize>,
    pub(super) early_return_lines: Vec<usize>,
    pub(super) mutated_places: Vec<String>,
    pub(super) guards: Vec<(usize, String)>,
    pub(super) callee_names: Vec<String>,
    pub(super) pointer_width_facts: Vec<String>,
    pub(super) param_return_connected: bool,
    pub(super) decoy_param_touch: bool,
}

impl<'a> FnFactVisitor<'a> {
    pub(super) const fn new(
        lines: &'a [&'a str],
        scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
        result_returning_fns: &'a BTreeSet<String>,
        param_return_connected: bool,
    ) -> Self {
        Self {
            lines,
            scip_result_lines,
            result_returning_fns,
            unsafe_lines: Vec::new(),
            err_swallow_lines: Vec::new(),
            clone_lines: Vec::new(),
            early_return_lines: Vec::new(),
            mutated_places: Vec::new(),
            guards: Vec::new(),
            callee_names: Vec::new(),
            pointer_width_facts: Vec::new(),
            param_return_connected,
            decoy_param_touch: false,
        }
    }

    fn line_text(&self, line_1based: usize) -> String {
        self.lines
            .get(line_1based.saturating_sub(1))
            .map_or_else(String::new, |s| s.trim().to_owned())
    }
}

impl<'ast> Visit<'ast> for FnFactVisitor<'_> {
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.unsafe_lines.push(node.unsafe_token.span.start().line);
        visit::visit_expr_unsafe(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let ln = node.if_token.span.start().line;
        self.guards.push((ln, self.line_text(ln)));
        visit::visit_expr_if(self, node);
    }
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.early_return_lines
            .push(node.return_token.span.start().line);
        visit::visit_expr_return(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.mutated_places
            .push(self.line_text(expr_span_line(&node.left)));
        visit::visit_expr_assign(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
            syn::BinOp::AddAssign(_)
                | syn::BinOp::SubAssign(_)
                | syn::BinOp::MulAssign(_)
                | syn::BinOp::DivAssign(_)
                | syn::BinOp::BitOrAssign(_)
                | syn::BinOp::BitAndAssign(_)
        ) {
            self.mutated_places
                .push(self.line_text(expr_span_line(&node.left)));
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let ln = node.match_token.span.start().line;
        self.guards.push((ln, self.line_text(ln)));
        visit::visit_expr_match(self, node);
    }
    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if node.mac.path.is_ident("assert") {
            let ln = node.mac.path.span().start().line;
            self.guards.push((ln, self.line_text(ln)));
        }
        visit::visit_expr_macro(self, node);
    }
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Local(loc) = node {
            let ln = loc.span().start().line;
            let line_txt = self.line_text(ln);
            if loc.init.as_ref().is_some_and(|i| i.diverge.is_some()) {
                self.guards.push((ln, line_txt.clone()));
            }
            if line_txt.starts_with("let _ =")
                && (line_txt.contains(".len()") || line_txt.contains(".is_empty()"))
            {
                self.decoy_param_touch = true;
            }
            if line_txt.starts_with("let _ =")
                && !line_txt.contains(".len()")
                && !line_txt.contains(".is_empty()")
                && let Some(init) = &loc.init
                && is_likely_result_swallow(
                    "ok",
                    &init.expr,
                    self.scip_result_lines.and_then(|m| m.get(&ln)).copied(),
                    self.result_returning_fns,
                )
            {
                self.err_swallow_lines.push(ln);
            }
        }
        visit::visit_stmt(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = &*node.func {
            let joined = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if !self.callee_names.contains(&joined) {
                self.callee_names.push(joined);
            }
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        let line = node.method.span().start().line;
        if matches!(
            m.as_str(),
            "unwrap_or_default" | "unwrap_or" | "unwrap_or_else" | "ok"
        ) && is_likely_result_swallow(
            &m,
            &node.receiver,
            self.scip_result_lines.and_then(|mp| mp.get(&line)).copied(),
            self.result_returning_fns,
        ) {
            self.err_swallow_lines.push(line);
        }
        if is_mutating_method(&m) {
            self.mutated_places.push(self.line_text(line));
        }
        if m == "clone" || m.ends_with("_cloned") {
            self.clone_lines.push(line);
        }
        if m == "cast"
            && let Some(turbo) = &node.turbofish
        {
            let width_note = pointer_cast_width_fact(&turbo.args);
            if let Some(note) = width_note
                && !self.pointer_width_facts.contains(&note)
            {
                self.pointer_width_facts.push(note);
            }
        }
        if !self.callee_names.contains(&m) {
            self.callee_names.push(m);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn pointer_cast_width_fact(
    args: &syn::punctuated::Punctuated<syn::GenericArgument, syn::Token![,]>,
) -> Option<String> {
    let first = args.first()?;
    let syn::GenericArgument::Type(syn::Type::Path(p)) = first else {
        return None;
    };
    let ty = p.path.segments.last()?.ident.to_string();
    let bytes = match ty.as_str() {
        "u16" | "i16" => 2,
        "u32" | "i32" | "f32" => 4,
        "u64" | "i64" | "f64" => 8,
        "u128" | "i128" => 16,
        _ => return None,
    };
    Some(format!(
        "cast::<{ty}> reads {bytes} bytes: guard MUST enforce offset + {bytes} <= buf.len() (or checked_add)"
    ))
}

pub(super) fn render_signature_line(lines: &[&str], sig_start: usize, body_start: usize) -> String {
    let s = sig_start.saturating_sub(1);
    let e = body_start.min(lines.len());
    let joined = lines
        .get(s..e)
        .unwrap_or(&[])
        .iter()
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    joined
        .split('{')
        .next()
        .unwrap_or(&joined)
        .trim()
        .to_owned()
}
