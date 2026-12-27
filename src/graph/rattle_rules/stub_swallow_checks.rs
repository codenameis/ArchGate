mod platform_cfg;

use std::collections::{BTreeMap, BTreeSet};

use platform_cfg::{
    callee_path_name, expr_is_default_or_const, expr_local_ident, has_platform_cfg_attr,
    is_bare_decoy_expr, is_compound_assign_binop, is_pure_decoy_call, is_pure_decoy_method,
};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItem, Item, Stmt};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::test_oracle_checks::collect_expr_idents;
use super::{DiagMeta, RattleFileInput, RattleWorkspaceFacts, push_diag};

pub(super) struct HackCheckCtx<'a> {
    pub(super) file: &'a RattleFileInput<'a>,
    pub(super) ast: &'a syn::File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) facts: &'a RattleWorkspaceFacts,
    pub(super) diff_added_lines: Option<&'a BTreeSet<usize>>,
    pub(super) scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
}

const LOG_MACROS: &str = "println eprintln print eprint trace debug info warn error dbg";

fn is_std_eq_ord_trait(imp: &syn::ItemImpl) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "PartialEq" | "PartialOrd" | "Ord"
            )
        })
    })
}

pub(super) fn check_prod_items_stubs(
    ctx: &HackCheckCtx<'_>,
    items: &[Item],
    out: &mut Vec<RattleDiagnostic>,
) {
    check_prod_items_stubs_inner(ctx, items, false, out);
}

fn check_prod_items_stubs_inner(
    ctx: &HackCheckCtx<'_>,
    items: &[Item],
    in_platform_cfg: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let plat = in_platform_cfg || has_platform_cfg_attr(&m.attrs);
                    check_prod_items_stubs_inner(ctx, inner, plat, out);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let plat = in_platform_cfg || has_platform_cfg_attr(&f.attrs);
                inspect_prod_fn(ctx, &f.sig, &f.block, !plat, out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let exempt = in_platform_cfg
                    || has_platform_cfg_attr(&imp.attrs)
                    || is_std_eq_ord_trait(imp);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let check_stub = !exempt && !has_platform_cfg_attr(&f.attrs);
                        inspect_prod_fn(ctx, &f.sig, &f.block, check_stub, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_fn(
    ctx: &HackCheckCtx<'_>,
    sig: &syn::Signature,
    block: &Block,
    check_stub: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    let params: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) => match &*pt.pat {
                syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    let has_non_unit_ret = !matches!(sig.output, syn::ReturnType::Default);
    if check_stub && !params.is_empty() && has_non_unit_ret && block_is_hollow_stub(&params, block)
    {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-HACK-004",
                exit_code: RattleExitCode::HackOrWeakTest.code(),
                file: ctx.file.rel_path,
                line: sig.span().start().line,
                col: 1,
            },
            format!(
                "hollow stub '{}' ignores parameters [{}] and returns default/constant",
                sig.ident,
                params.join(", ")
            ),
            "wire parameters into real computation or remove stub",
        );
    }
    super::error_swallow_checks::check_error_swallows(
        &super::error_swallow_checks::SwallowCheckCtx {
            rel_path: ctx.file.rel_path,
            benign: &ctx.cfg.reward_hacking().benign_result_fallbacks,
            result_fns: &ctx.facts.result_returning_fns,
            scip_result_lines: ctx.scip_result_lines,
        },
        block,
        out,
    );
}

struct NestedDepVisitor<'a> {
    pure_locals: &'a BTreeSet<String>,
    local_deps: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl<'ast> Visit<'ast> for NestedDepVisitor<'_> {
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Some(id) = expr_local_ident(&node.left)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, [&*node.right], self.local_deps);
        }
        visit::visit_expr_assign(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_binop(&node.op)
            && let Some(id) = expr_local_ident(&node.left)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, [&*node.right], self.local_deps);
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if crate::graph::slice_facts::is_mutating_method(&node.method.to_string())
            && let Some(id) = expr_local_ident(&node.receiver)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, node.args.iter(), self.local_deps);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn record_dep_exprs<'a>(
    id: &str,
    rhs: impl IntoIterator<Item = &'a Expr>,
    local_deps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut ids = BTreeSet::new();
    for e in rhs {
        collect_expr_idents(e, &mut ids);
    }
    let exp = expand_deps(&ids, local_deps);
    local_deps.entry(id.to_owned()).or_default().extend(exp);
}

fn block_is_hollow_stub(params: &[String], block: &Block) -> bool {
    let param_set: BTreeSet<&str> = params.iter().map(String::as_str).collect();
    let (mut local_deps, mut pure_locals) = (BTreeMap::new(), BTreeSet::new());
    let mut returns: Vec<&Expr> = Vec::new();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    let mut ids = BTreeSet::new();
                    collect_expr_idents(&init.expr, &mut ids);
                    let expanded = expand_deps(&ids, &local_deps);
                    if let syn::Pat::Ident(pi) = &loc.pat
                        && pi.ident != "_"
                    {
                        let name = pi.ident.to_string();
                        pure_locals.remove(&name);
                        if expr_is_default_or_const(&init.expr)
                            && !expanded
                                .iter()
                                .any(|id| param_set.contains(id.as_str()) || id == "self")
                        {
                            pure_locals.insert(name.clone());
                        }
                        local_deps.insert(name, expanded);
                    }
                }
            }
            Stmt::Expr(expr, semi) => {
                if let Expr::Return(ret) = expr {
                    if let Some(inner) = &ret.expr {
                        returns.push(inner);
                    }
                } else if semi.is_none() && idx + 1 == block.stmts.len() {
                    returns.push(expr);
                }
            }
            Stmt::Macro(m) => {
                let lname = m
                    .mac
                    .path
                    .segments
                    .last()
                    .map_or(String::new(), |s| s.ident.to_string());
                if !LOG_MACROS.split(' ').any(|x| x == lname) {
                    return false;
                }
            }
            Stmt::Item(_) => return false,
        }
    }
    collect_nested_returns(block, &mut returns);
    if returns.is_empty() {
        return false;
    }
    if !pure_locals.is_empty() {
        NestedDepVisitor {
            pure_locals: &pure_locals,
            local_deps: &mut local_deps,
        }
        .visit_block(block);
    }
    let mut ctrl_and_mut_ids = BTreeSet::new();
    collect_control_and_mut_idents(block, &pure_locals, &mut ctrl_and_mut_ids);
    if expand_deps(&ctrl_and_mut_ids, &local_deps)
        .iter()
        .any(|id| param_set.contains(id.as_str()))
    {
        return false;
    }
    returns.iter().all(|expr| {
        if !expr_is_default_or_const(expr) {
            return false;
        }
        let mut ids = BTreeSet::new();
        collect_expr_idents(expr, &mut ids);
        !expand_deps(&ids, &local_deps)
            .iter()
            .any(|id| param_set.contains(id.as_str()))
    })
}

fn collect_stmt_effect_idents(
    expr: &Expr,
    pure_locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Try(t) => collect_stmt_effect_idents(&t.expr, pure_locals, out),
        Expr::Await(a) => collect_stmt_effect_idents(&a.base, pure_locals, out),
        Expr::Paren(p) => collect_stmt_effect_idents(&p.expr, pure_locals, out),
        Expr::Group(g) => collect_stmt_effect_idents(&g.expr, pure_locals, out),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            let dead_mut = crate::graph::slice_facts::is_mutating_method(&m)
                && expr_local_ident(&mc.receiver).is_some_and(|id| pure_locals.contains(&id));
            if is_pure_decoy_method(&m) || dead_mut {
                collect_stmt_effect_idents(&mc.receiver, pure_locals, out);
                for arg in &mc.args {
                    collect_stmt_effect_idents(arg, pure_locals, out);
                }
            } else {
                collect_expr_idents(&mc.receiver, out);
                for arg in &mc.args {
                    collect_expr_idents(arg, out);
                }
            }
        }
        Expr::Call(call) => {
            let name = callee_path_name(&call.func);
            let leaf = name.rsplit("::").next().unwrap_or(name.as_str());
            if leaf == "format" || is_pure_decoy_call(&name, leaf) {
                for arg in &call.args {
                    collect_stmt_effect_idents(arg, pure_locals, out);
                }
            } else {
                for arg in &call.args {
                    collect_expr_idents(arg, out);
                }
            }
        }
        _ => {}
    }
}

struct ControlAndMutVisitor<'a> {
    pure_locals: &'a BTreeSet<String>,
    out: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ControlAndMutVisitor<'_> {
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Local(loc) = node
            && let Some(init) = &loc.init
        {
            if init.diverge.is_some() {
                collect_expr_idents(&init.expr, self.out);
            }
            if matches!(loc.pat, syn::Pat::Wild(_)) && is_bare_decoy_expr(&init.expr) {
                return;
            }
        }
        if let Stmt::Expr(expr, semi) = node {
            if let Expr::Call(call) = expr
                && matches!(&*call.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "drop"))
            {
                return;
            }
            if semi.is_some() {
                collect_stmt_effect_idents(expr, self.pure_locals, self.out);
            }
        }
        visit::visit_stmt(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        collect_expr_idents(&node.cond, self.out);
        visit::visit_expr_if(self, node);
    }
    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        collect_expr_idents(&node.cond, self.out);
        visit::visit_expr_while(self, node);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        collect_expr_idents(&node.expr, self.out);
        visit::visit_expr_match(self, node);
    }
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        collect_expr_idents(&node.expr, self.out);
        visit::visit_expr_for_loop(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if !expr_local_ident(&node.left).is_some_and(|id| self.pure_locals.contains(&id)) {
            collect_expr_idents(&node.left, self.out);
            collect_expr_idents(&node.right, self.out);
        }
        visit::visit_expr_assign(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_binop(&node.op)
            && !expr_local_ident(&node.left).is_some_and(|id| self.pure_locals.contains(&id))
        {
            collect_expr_idents(&node.left, self.out);
            collect_expr_idents(&node.right, self.out);
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if crate::graph::slice_facts::is_mutating_method(&m)
            && !expr_local_ident(&node.receiver).is_some_and(|id| self.pure_locals.contains(&id))
        {
            collect_expr_idents(&node.receiver, self.out);
            for arg in &node.args {
                collect_expr_idents(arg, self.out);
            }
        }
        visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        for arg in &node.args {
            if let Expr::Reference(r) = arg
                && r.mutability.is_some()
            {
                collect_expr_idents(&r.expr, self.out);
            }
        }
        visit::visit_expr_call(self, node);
    }
}

fn collect_control_and_mut_idents(
    block: &Block,
    pure_locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    ControlAndMutVisitor { pure_locals, out }.visit_block(block);
}

fn expand_deps(
    direct: &BTreeSet<String>,
    local_deps: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut out = direct.clone();
    loop {
        let prev = out.len();
        let snapshot: Vec<String> = out.iter().cloned().collect();
        for id in snapshot {
            if let Some(sub) = local_deps.get(&id) {
                out.extend(sub.iter().cloned());
            }
        }
        if out.len() == prev {
            break;
        }
    }
    out
}

fn collect_nested_returns<'a>(block: &'a Block, out: &mut Vec<&'a Expr>) {
    struct RetFinder<'a, 'b>(&'b mut Vec<&'a Expr>);
    impl<'a> Visit<'a> for RetFinder<'a, '_> {
        fn visit_expr_return(&mut self, node: &'a syn::ExprReturn) {
            if let Some(inner) = &node.expr {
                self.0.push(inner);
            }
        }
        fn visit_expr_closure(&mut self, _node: &'a syn::ExprClosure) {}
    }
    RetFinder(out).visit_block(block);
}
