use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, File, ImplItem, Item, Stmt};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::literal_oracle::collect_diff_prod_branch_literals;
use super::test_oracle_checks::{
    calls_any_prod_symbol, collect_expr_idents, extract_should_panic_expected,
    measure_block_asserts, quote_compact_call,
};
use super::{DiagMeta, RattleFileInput, RattleWorkspaceFacts, push_diag};

pub(super) fn check_file_hacks_and_tests(
    file: &RattleFileInput<'_>,
    ast: &File,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    diff_added_lines: Option<&BTreeSet<usize>>,
    out: &mut Vec<RattleDiagnostic>,
) {
    if !file.is_dedicated_test {
        check_prod_cfg_test_duality(file.rel_path, ast, out);
        check_prod_stubs_and_swallows(file.rel_path, ast, cfg, out);
        if let Some(lines) = diff_added_lines {
            for (lit, line, col) in collect_diff_prod_branch_literals(file.source, lines) {
                if let Some((tf, tl)) = facts.test_literals.get(&lit) {
                    push_diag(
                        out,
                        DiagMeta {
                            rule_id: "RG-HACK-003",
                            exit_code: RattleExitCode::HackOrWeakTest.code(),
                            file: file.rel_path,
                            line,
                            col,
                        },
                        format!("prod branch literal '{lit}' matches test fixture at {tf}:{tl}"),
                        "implement general domain rule instead of test-case hardcoding",
                    );
                }
            }
        }
    }
    check_exit_and_tests(file, ast, cfg, facts, out);
}

fn check_prod_cfg_test_duality(rel_path: &str, ast: &File, out: &mut Vec<RattleDiagnostic>) {
    for v in crate::graph::rules::check_prod_test_cheating(ast) {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-HACK-001",
                exit_code: RattleExitCode::HackOrWeakTest.code(),
                file: rel_path,
                line: v.line,
                col: 1,
            },
            v.message,
            "remove cfg(test) branch inside production code",
        );
    }
}

fn check_prod_stubs_and_swallows(
    rel_path: &str,
    ast: &File,
    cfg: &RattleGateConfig,
    out: &mut Vec<RattleDiagnostic>,
) {
    for item in &ast.items {
        match item {
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                inspect_prod_fn(&f.sig, &f.block, rel_path, cfg, out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        inspect_prod_fn(&f.sig, &f.block, rel_path, cfg, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_fn(
    sig: &syn::Signature,
    block: &Block,
    rel_path: &str,
    cfg: &RattleGateConfig,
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
    if !params.is_empty() && has_non_unit_ret && block_is_hollow_stub(&params, block) {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-HACK-004",
                exit_code: RattleExitCode::HackOrWeakTest.code(),
                file: rel_path,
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
    SwallowVisitor {
        rel_path,
        benign: &cfg.reward_hacking().benign_result_fallbacks,
        out,
    }
    .visit_block(block);
}

fn block_is_hollow_stub(params: &[String], block: &Block) -> bool {
    if block.stmts.len() != 1 {
        return false;
    }
    let Some(Stmt::Expr(expr, _)) = block.stmts.first() else {
        return false;
    };
    if !expr_is_default_or_const(expr) {
        return false;
    }
    let mut ids = BTreeSet::new();
    collect_expr_idents(expr, &mut ids);
    !params.iter().any(|p| ids.contains(p))
}

fn expr_is_default_or_const(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "None"),
        Expr::Call(c) => {
            let callee = match &*c.func {
                Expr::Path(p) => p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
                _ => String::new(),
            };
            matches!(
                callee.as_str(),
                "Default::default"
                    | "Vec::new"
                    | "String::new"
                    | "BTreeMap::new"
                    | "HashMap::new"
                    | "BTreeSet::new"
            ) || (callee == "Ok"
                && c.args.len() == 1
                && c.args.first().is_some_and(expr_is_default_or_const))
        }
        _ => false,
    }
}

struct SwallowVisitor<'a> {
    rel_path: &'a str,
    benign: &'a [String],
    out: &'a mut Vec<RattleDiagnostic>,
}

impl<'ast> Visit<'ast> for SwallowVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(
            m.as_str(),
            "unwrap_or_default" | "unwrap_or" | "unwrap_or_else" | "ok"
        ) {
            let recv_txt = quote_compact_call(&node.receiver);
            let is_benign = self.benign.iter().any(|b| recv_txt.contains(b.as_str()));
            if !is_benign {
                push_diag(
                    self.out,
                    DiagMeta {
                        rule_id: "RG-HACK-005",
                        exit_code: RattleExitCode::HackOrWeakTest.code(),
                        file: self.rel_path,
                        line: node.method.span().start().line,
                        col: node.method.span().start().column + 1,
                    },
                    format!("potential silent error swallow via '.{m}(...)'"),
                    "propagate error with '?' or handle Err explicitly with telemetry",
                );
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn check_exit_and_tests(
    file: &RattleFileInput<'_>,
    ast: &File,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    out: &mut Vec<RattleDiagnostic>,
) {
    let is_lib_or_test = file.is_dedicated_test || file.is_workspace_lib_or_mod;
    ExitAndTestVisitor {
        file,
        cfg,
        facts,
        in_test: file.is_dedicated_test || attrs_have_cfg_test(&ast.attrs),
        is_lib_or_test,
        out,
    }
    .visit_file(ast);
}

struct ExitAndTestVisitor<'a> {
    file: &'a RattleFileInput<'a>,
    cfg: &'a RattleGateConfig,
    facts: &'a RattleWorkspaceFacts,
    in_test: bool,
    is_lib_or_test: bool,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl ExitAndTestVisitor<'_> {
    fn inspect_test_fn(&mut self, f: &syn::ItemFn) {
        let name = f.sig.ident.to_string();
        let line = f.sig.span().start().line;
        let has_should_panic = f.attrs.iter().any(|a| {
            a.path().is_ident("should_panic")
                && extract_should_panic_expected(a).is_some_and(|s| !s.is_empty())
        });
        let profile = measure_block_asserts(&f.block);
        if (!has_should_panic && profile.count == 0) || profile.only_tautology {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-TEST-001",
                    exit_code: RattleExitCode::HackOrWeakTest.code(),
                    file: self.file.rel_path,
                    line,
                    col: 1,
                },
                format!("vacuous or tautological test '{name}'"),
                "assert concrete observable production output",
            );
        }
        let is_compile_fail = self
            .cfg
            .reward_hacking()
            .compile_fail_harnesses
            .iter()
            .any(|h| self.file.rel_path.contains(h.as_str()));
        if !is_compile_fail && !calls_any_prod_symbol(&f.block, &self.facts.prod_fn_names) {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-TEST-002",
                    exit_code: RattleExitCode::HackOrWeakTest.code(),
                    file: self.file.rel_path,
                    line,
                    col: 1,
                },
                format!("orphan test '{name}' calls zero workspace production symbols"),
                "invoke target production API or delete mock-only test",
            );
        }
        if profile.only_weak_ok_some && profile.count > 0 {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-TEST-003",
                    exit_code: RattleExitCode::HackOrWeakTest.code(),
                    file: self.file.rel_path,
                    line,
                    col: 1,
                },
                format!("weak oracle in '{name}' checks only is_ok/is_some"),
                "unwrap/match payload and assert concrete fields or values",
            );
        }
    }
}

impl<'ast> Visit<'ast> for ExitAndTestVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let prev = self.in_test;
        self.in_test = prev || attrs_have_cfg_test(&node.attrs);
        visit::visit_item_mod(self, node);
        self.in_test = prev;
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let is_test = node.attrs.iter().any(is_test_fn_attr);
        if is_test {
            self.inspect_test_fn(node);
        }
        let prev = self.in_test;
        self.in_test = prev || is_test || attrs_have_cfg_test(&node.attrs);
        visit::visit_item_fn(self, node);
        self.in_test = prev;
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if (self.in_test || self.is_lib_or_test)
            && let Expr::Path(ep) = &*node.func
        {
            let joined = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if matches!(
                joined.as_str(),
                "process::exit"
                    | "std::process::exit"
                    | "process::abort"
                    | "std::process::abort"
                    | "libc::exit"
                    | "libc::_exit"
            ) {
                push_diag(
                    self.out,
                    DiagMeta {
                        rule_id: "RG-HACK-002",
                        exit_code: RattleExitCode::HackOrWeakTest.code(),
                        file: self.file.rel_path,
                        line: ep.span().start().line,
                        col: 1,
                    },
                    format!("process termination call '{joined}' in test or library path"),
                    "return Result/ExitCode instead of exiting process",
                );
            }
        }
        visit::visit_expr_call(self, node);
    }
}
