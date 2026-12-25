use syn::File;
use syn::visit::{self, Visit};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::attrs_have_cfg_test;
use super::{DiagMeta, push_diag};

pub(super) fn check_nesting(
    rel_path: &str,
    ast: &File,
    cfg: &RattleGateConfig,
    out: &mut Vec<RattleDiagnostic>,
) {
    let mut visitor = NestingVisitor {
        rel_path,
        max_depth: cfg.cohesion().max_nesting_depth,
        depth: 0,
        out,
    };
    visitor.visit_file(ast);
}

struct NestingVisitor<'a> {
    rel_path: &'a str,
    max_depth: usize,
    depth: usize,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl NestingVisitor<'_> {
    fn enter_control(&mut self, line: usize) {
        self.depth += 1;
        if self.depth > self.max_depth {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-COH-002",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: self.rel_path,
                    line,
                    col: 1,
                },
                format!(
                    "cohesion limit exceeded (nesting={}, max={})",
                    self.depth, self.max_depth
                ),
                "flatten control flow with let ... else and early return",
            );
        }
    }
}

impl<'ast> Visit<'ast> for NestingVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.enter_control(node.if_token.span.start().line);
        visit::visit_expr_if(self, node);
        self.depth = self.depth.saturating_sub(1);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.enter_control(node.match_token.span.start().line);
        visit::visit_expr_match(self, node);
        self.depth = self.depth.saturating_sub(1);
    }
    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.enter_control(node.loop_token.span.start().line);
        visit::visit_expr_loop(self, node);
        self.depth = self.depth.saturating_sub(1);
    }
    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.enter_control(node.while_token.span.start().line);
        visit::visit_expr_while(self, node);
        self.depth = self.depth.saturating_sub(1);
    }
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.enter_control(node.for_token.span.start().line);
        visit::visit_expr_for_loop(self, node);
        self.depth = self.depth.saturating_sub(1);
    }
}
