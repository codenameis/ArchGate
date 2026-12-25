mod test_facts;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItem, Item, Macro, Pat, Stmt};

use super::fn_mutation::unwrap_expr;
use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::{LocalAstSummary, RuleViolation, SansIoFact};
use test_facts::{check_cfg_test_string_slice, check_vacuous_asserts};

const SYNC_PATH_METHODS: [&str; 4] = ["exists", "is_file", "is_dir", "canonicalize"];

pub(super) fn extract_v04_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    let file_is_test = attrs_have_cfg_test(&ast.attrs);
    walk_items(&ast.items, file_is_test, summary);
}

fn walk_items(items: &[Item], in_test_ctx: bool, summary: &mut LocalAstSummary) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    walk_items(inner, in_test_ctx || attrs_have_cfg_test(&m.attrs), summary);
                }
            }
            Item::Fn(f) => {
                let is_test_attr = f.attrs.iter().any(is_test_fn_attr);
                let item_is_test = in_test_ctx || attrs_have_cfg_test(&f.attrs) || is_test_attr;
                if item_is_test {
                    if is_test_attr {
                        check_vacuous_asserts(&f.sig.ident.to_string(), &f.block, summary);
                    }
                    check_cfg_test_string_slice(&f.block, summary);
                } else {
                    inspect_prod_block(&f.block, summary);
                }
            }
            Item::Impl(imp) => {
                let imp_is_test = in_test_ctx || attrs_have_cfg_test(&imp.attrs);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii {
                        let is_test_attr = f.attrs.iter().any(is_test_fn_attr);
                        let item_is_test =
                            imp_is_test || attrs_have_cfg_test(&f.attrs) || is_test_attr;
                        if item_is_test {
                            if is_test_attr {
                                check_vacuous_asserts(&f.sig.ident.to_string(), &f.block, summary);
                            }
                            check_cfg_test_string_slice(&f.block, summary);
                        } else {
                            inspect_prod_block(&f.block, summary);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_block(block: &Block, summary: &mut LocalAstSummary) {
    ProdV04Visitor {
        summary,
        in_unreach_context: false,
    }
    .visit_block(block);
}

struct ProdV04Visitor<'a> {
    summary: &'a mut LocalAstSummary,
    in_unreach_context: bool,
}

impl ProdV04Visitor<'_> {
    fn emit_unreachable(&mut self, line: usize) {
        let already = self
            .summary
            .rule_violations
            .iter()
            .any(|v| v.rule_id == "IRONCLAD-006" && v.line == line);
        if !already {
            self.summary.rule_violations.push(RuleViolation {
                rule_id: "IRONCLAD-006".to_owned(),
                line,
                message: "CHEAT-UNREACHABLE-001: reachable error/none/else branch disguised with `unreachable!()`".to_owned(),
                subkind: "cheat_unreachable".to_owned(),
            });
        }
    }

    fn push_sans_io(&mut self, target: String, line: usize) {
        let exists = self
            .summary
            .sans_io_calls
            .iter()
            .any(|f| f.line == line && f.target == target);
        if !exists {
            self.summary.sans_io_calls.push(SansIoFact { target, line });
        }
    }
}

impl<'ast> Visit<'ast> for ProdV04Visitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let is_test = match node {
            Item::Mod(m) => attrs_have_cfg_test(&m.attrs),
            Item::Fn(f) => attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr),
            Item::Impl(i) => attrs_have_cfg_test(&i.attrs),
            _ => false,
        };
        if is_test {
            return;
        }
        let prev = self.in_unreach_context;
        self.in_unreach_context = false;
        visit::visit_item(self, node);
        self.in_unreach_context = prev;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let prev = self.in_unreach_context;
        self.in_unreach_context = false;
        visit::visit_expr_closure(self, node);
        self.in_unreach_context = prev;
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Local(local) = node
            && let Some(init) = &local.init
        {
            self.visit_expr(&init.expr);
            if let Some((_, div)) = &init.diverge {
                let prev = self.in_unreach_context;
                self.in_unreach_context = true;
                self.visit_expr(div);
                self.in_unreach_context = prev;
            }
            return;
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let scrutin_opt_res = expr_looks_fallible(&node.expr);
        for arm in &node.arms {
            let risky = pat_is_err_or_none(&arm.pat)
                || (scrutin_opt_res && matches!(arm.pat, Pat::Wild(_)));
            let prev = self.in_unreach_context;
            if risky {
                self.in_unreach_context = true;
            }
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            self.visit_expr(&arm.body);
            self.in_unreach_context = prev;
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        if let Some((_, else_expr)) = &node.else_branch {
            let prev = self.in_unreach_context;
            if cond_has_expr_let(&node.cond) {
                self.in_unreach_context = true;
            }
            self.visit_expr(else_expr);
            self.in_unreach_context = prev;
        }
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segs: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["ureq", rest @ ..] => {
                let label = if rest.is_empty() {
                    "ureq".to_owned()
                } else {
                    format!("ureq::{}", rest.join("::"))
                };
                self.push_sans_io(label, node.span().start().line);
            }
            ["reqwest", "blocking", ..] => {
                self.push_sans_io("reqwest::blocking".to_owned(), node.span().start().line);
            }
            _ => {}
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if node.args.is_empty() && SYNC_PATH_METHODS.contains(&m.as_str()) {
            self.push_sans_io(format!("Path::{m}"), node.method.span().start().line);
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(last) = node.path.segments.last() {
            let ident = last.ident.to_string();
            let line = last.ident.span().start().line;
            if ident == "unreachable" && self.in_unreach_context {
                self.emit_unreachable(line);
            } else if ident == "println" || ident == "eprintln" {
                self.push_sans_io(format!("std::io::{ident}"), line);
            }
        }
        visit::visit_macro(self, node);
    }
}

fn pat_is_err_or_none(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(ts) => ts.path.segments.last().is_some_and(|s| s.ident == "Err"),
        Pat::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::Ident(pi) => pi.ident == "None" && pi.subpat.is_none(),
        Pat::Or(o) => o.cases.iter().any(pat_is_err_or_none),
        Pat::Reference(r) => pat_is_err_or_none(&r.pat),
        _ => false,
    }
}

fn cond_has_expr_let(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Let(_) => true,
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            cond_has_expr_let(&b.left) || cond_has_expr_let(&b.right)
        }
        _ => false,
    }
}

fn expr_looks_fallible(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "get" | "first" | "last" | "pop" | "next" | "find" | "parse" | "ok" | "err" | "lock"
        ),
        Expr::Call(c) => {
            if let Expr::Path(ep) = unwrap_expr(&c.func) {
                ep.path
                    .segments
                    .last()
                    .is_some_and(|s| matches!(s.ident.to_string().as_str(), "Some" | "Ok" | "Err"))
            } else {
                false
            }
        }
        _ => false,
    }
}
