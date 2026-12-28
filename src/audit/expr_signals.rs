use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Block, Expr, Fields, ImplItem, Item, Stmt, TraitItem, Type};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::scip::ScipSymbolLookup;

use super::mod_index::WorkspaceReturnTable;
use super::signals::SignalFinding;
use super::truncate_flow::unwrap_expr;
use super::truncate_signal::{LocalType, TruncateFileCtx, analyze_fn_truncate, classify_syn_type};

pub(super) fn inspect_file_expr_signals(
    rel_path: &str,
    ast: &syn::File,
    ret_table: &WorkspaceReturnTable<'_>,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
    findings: &mut Vec<SignalFinding>,
    skipped: &mut BTreeSet<String>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let struct_fields = collect_struct_field_types(&ast.items);
    let ctx = TruncateFileCtx {
        rel_path,
        ret_table,
        scip_lookup,
        struct_fields: &struct_fields,
    };
    inspect_items(&ast.items, &ctx, findings, skipped);
}

fn inspect_items(
    items: &[Item],
    ctx: &TruncateFileCtx<'_>,
    findings: &mut Vec<SignalFinding>,
    skipped: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    inspect_items(inner, ctx, findings, skipped);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                analyze_fn_exprs(
                    &super::truncate_signal::TruncateFnInput {
                        owner: None,
                        sig: &f.sig,
                        block: &f.block,
                    },
                    ctx,
                    findings,
                    skipped,
                );
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = type_name_last(&imp.self_ty);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        analyze_fn_exprs(
                            &super::truncate_signal::TruncateFnInput {
                                owner: Some(&owner),
                                sig: &f.sig,
                                block: &f.block,
                            },
                            ctx,
                            findings,
                            skipped,
                        );
                    }
                }
            }
            Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(f) = ti
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && let Some(blk) = &f.default
                    {
                        analyze_fn_exprs(
                            &super::truncate_signal::TruncateFnInput {
                                owner: None,
                                sig: &f.sig,
                                block: blk,
                            },
                            ctx,
                            findings,
                            skipped,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn analyze_fn_exprs(
    input: &super::truncate_signal::TruncateFnInput<'_>,
    ctx: &TruncateFileCtx<'_>,
    findings: &mut Vec<SignalFinding>,
    skipped: &mut BTreeSet<String>,
) {
    CmdSwallowVisitor {
        rel_path: ctx.rel_path,
        safe_early_return_lines: BTreeSet::new(),
        findings,
    }
    .visit_block(input.block);
    analyze_fn_truncate(input, ctx, findings, skipped);
}

struct CmdSwallowVisitor<'a> {
    rel_path: &'a str,
    safe_early_return_lines: BTreeSet<usize>,
    findings: &'a mut Vec<SignalFinding>,
}

impl<'ast> Visit<'ast> for CmdSwallowVisitor<'_> {
    fn visit_block(&mut self, node: &'ast Block) {
        for (idx, stmt) in node.stmts.iter().enumerate() {
            if let Stmt::Expr(Expr::If(e), _) = stmt
                && is_status_success_expr(&e.cond)
                && e.else_branch.is_none()
                && e.then_branch
                    .stmts
                    .iter()
                    .any(|s| matches!(s, Stmt::Expr(Expr::Return(_), _)))
                && node
                    .stmts
                    .get(idx + 1..)
                    .is_some_and(|rest| rest.iter().any(stmt_propagates_error))
            {
                self.safe_early_return_lines
                    .insert(e.if_token.span.start().line);
            }
        }
        visit::visit_block(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if matches!(method.as_str(), "then" | "then_some") && is_status_success_expr(&node.receiver)
        {
            self.findings.push(SignalFinding {
                rule_id: "SIG-CMD-SWALLOW-001".to_owned(),
                severity: crate::policy::Severity::Warning,
                file: self.rel_path.to_owned(),
                line: node.method.span().start().line,
                detail: format!("status.success().{method}()"),
                message: format!(
                    "command exit status silently converted via `.status.success().{method}(...)`"
                ),
            });
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let line = node.if_token.span.start().line;
        if is_status_success_expr(&node.cond)
            && !self.safe_early_return_lines.contains(&line)
            && !node
                .else_branch
                .as_ref()
                .is_some_and(|(_, el)| stmt_propagates_error(&Stmt::Expr((**el).clone(), None)))
        {
            self.findings.push(SignalFinding {
                rule_id: "SIG-CMD-SWALLOW-001".to_owned(),
                severity: crate::policy::Severity::Warning,
                file: self.rel_path.to_owned(),
                line,
                detail: "if status.success()".to_owned(),
                message: "`if <cmd>.status.success()` branch does not propagate failure error"
                    .to_owned(),
            });
        }
        visit::visit_expr_if(self, node);
    }
}

fn is_status_success_expr(raw: &Expr) -> bool {
    let Expr::MethodCall(mc) = unwrap_expr(raw) else {
        return false;
    };
    mc.method == "success"
        && mc.args.is_empty()
        && matches!(&*mc.receiver, Expr::Field(ef) if matches!(&ef.member, syn::Member::Named(id) if id == "status"))
}

fn stmt_propagates_error(stmt: &Stmt) -> bool {
    struct ErrPropVisitor(bool);
    impl<'ast> Visit<'ast> for ErrPropVisitor {
        fn visit_expr(&mut self, node: &'ast Expr) {
            if self.0 {
                return;
            }
            match node {
                Expr::Try(_) => self.0 = true,
                Expr::Return(ret) => visit::visit_expr_return(self, ret),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "Err") => {
                    self.0 = true;
                }
                Expr::Call(c) if matches!(&*c.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "Err")) =>
                {
                    self.0 = true;
                }
                Expr::Macro(m)
                    if m.mac.path.segments.last().is_some_and(|s| {
                        matches!(
                            s.ident.to_string().as_str(),
                            "panic" | "bail" | "ensure" | "unreachable"
                        )
                    }) =>
                {
                    self.0 = true;
                }
                _ => visit::visit_expr(self, node),
            }
        }
    }
    let mut visitor = ErrPropVisitor(false);
    visitor.visit_stmt(stmt);
    visitor.0
}

fn type_name_last(mut ty: &Type) -> String {
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Reference(r) => ty = &r.elem,
            _ => break,
        }
    }
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Unknown".to_owned(), |s| s.ident.to_string()),
        _ => "Unknown".to_owned(),
    }
}

fn collect_struct_field_types(items: &[Item]) -> BTreeMap<(String, String), LocalType> {
    fn walk(items: &[Item], out: &mut BTreeMap<(String, String), LocalType>) {
        for item in items {
            if let Item::Mod(m) = item
                && !attrs_have_cfg_test(&m.attrs)
                && let Some((_, inner)) = &m.content
            {
                walk(inner, out);
            } else if let Item::Struct(s) = item
                && !attrs_have_cfg_test(&s.attrs)
                && let Fields::Named(named) = &s.fields
            {
                let sname = s.ident.to_string();
                for f in &named.named {
                    if let Some(id) = &f.ident {
                        out.insert((sname.clone(), id.to_string()), classify_syn_type(&f.ty, 0));
                    }
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(items, &mut out);
    out
}
