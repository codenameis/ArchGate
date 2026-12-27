use std::collections::{BTreeMap, BTreeSet};

use syn::Block;
use syn::visit::{self, Visit};

use crate::policy::{RattleDiagnostic, RattleExitCode};

use super::{DiagMeta, push_diag};

pub(super) struct SwallowCheckCtx<'a> {
    pub(super) rel_path: &'a str,
    pub(super) benign: &'a [String],
    pub(super) result_fns: &'a BTreeSet<String>,
    pub(super) scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
}

pub(super) fn check_error_swallows(
    ctx: &SwallowCheckCtx<'_>,
    block: &Block,
    out: &mut Vec<RattleDiagnostic>,
) {
    SwallowVisitor { ctx, out }.visit_block(block);
}

struct SwallowVisitor<'a, 'b> {
    ctx: &'a SwallowCheckCtx<'b>,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl<'ast> Visit<'ast> for SwallowVisitor<'_, '_> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(
            m.as_str(),
            "unwrap_or_default" | "unwrap_or" | "unwrap_or_else" | "ok"
        ) {
            let line = node.method.span().start().line;
            let scip_cls = self
                .ctx
                .scip_result_lines
                .and_then(|map| map.get(&line))
                .copied();
            let is_result_swallow = crate::graph::slice_facts::is_likely_result_swallow(
                &m,
                &node.receiver,
                scip_cls,
                self.ctx.result_fns,
            );
            if is_result_swallow {
                let recv_txt = crate::graph::slice_facts::render_receiver_chain(&node.receiver);
                let is_benign = self
                    .ctx
                    .benign
                    .iter()
                    .any(|b| recv_txt.contains(b.as_str()));
                if !is_benign {
                    push_diag(
                        self.out,
                        DiagMeta {
                            rule_id: "RG-HACK-005",
                            exit_code: RattleExitCode::HackOrWeakTest.code(),
                            file: self.ctx.rel_path,
                            line,
                            col: node.method.span().start().column + 1,
                        },
                        format!("potential silent error swallow via '.{m}(...)'"),
                        "propagate error with '?' or handle Err explicitly with telemetry",
                    );
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}
