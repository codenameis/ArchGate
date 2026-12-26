use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, File};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::literal_oracle::collect_diff_prod_branch_literals;
pub(super) use super::stub_swallow_checks::HackCheckCtx;
use super::stub_swallow_checks::check_prod_items_stubs;
use super::test_oracle_checks::{
    calls_any_prod_symbol, extract_should_panic_expected, measure_block_asserts,
};
use super::{DiagMeta, RattleFileInput, RattleWorkspaceFacts, push_diag};

pub(super) fn check_file_hacks_and_tests(ctx: &HackCheckCtx<'_>, out: &mut Vec<RattleDiagnostic>) {
    if !ctx.file.is_dedicated_test {
        check_prod_cfg_test_duality(ctx.file.rel_path, ctx.ast, out);
        check_prod_items_stubs(ctx, &ctx.ast.items, out);
        if let Some(lines) = ctx.diff_added_lines {
            for (lit, line, col) in collect_diff_prod_branch_literals(ctx.file.source, lines) {
                if !ctx.facts.prod_const_literals.contains(&lit)
                    && let Some((tf, tl)) = ctx.facts.test_literals.get(&lit)
                {
                    push_diag(
                        out,
                        DiagMeta {
                            rule_id: "RG-HACK-003",
                            exit_code: RattleExitCode::HackOrWeakTest.code(),
                            file: ctx.file.rel_path,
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
    check_exit_and_tests(ctx.file, ctx.ast, ctx.cfg, ctx.facts, out);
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
