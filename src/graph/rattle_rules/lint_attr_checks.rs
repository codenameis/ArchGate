use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, File, ImplItem, Item};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::{DiagMeta, push_diag};

pub(super) fn check_lint_attributes(
    rel_path: &str,
    ast: &File,
    cfg: &RattleGateConfig,
    in_tcb: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    let mut visitor = LintAttrVisitor {
        rel_path,
        cfg,
        in_tcb,
        out,
    };
    visitor.visit_file(ast);
}

struct LintAttrVisitor<'a> {
    rel_path: &'a str,
    cfg: &'a RattleGateConfig,
    in_tcb: bool,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl LintAttrVisitor<'_> {
    fn inspect_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            let line = attr.span().start().line;
            let col = attr.span().start().column + 1;
            let is_inner = matches!(attr.style, syn::AttrStyle::Inner(_));
            let meta = DiagMeta {
                rule_id: "RG-TRUST-004",
                exit_code: RattleExitCode::TrustViolation.code(),
                file: self.rel_path,
                line,
                col,
            };
            if attr.path().is_ident("allow") {
                push_diag(
                    self.out,
                    meta,
                    "unauthorized #[allow(...)] attribute",
                    "remove suppression attribute and resolve underlying defect",
                );
            } else if attr.path().is_ident("expect") {
                self.inspect_expect(attr, meta);
            } else if attr.path().is_ident("cfg_attr")
                && let Ok(list) = attr.meta.require_list()
                && list.tokens.to_string().contains("allow")
            {
                push_diag(
                    self.out,
                    meta,
                    "unauthorized cfg_attr(..., allow(...)) bypass",
                    "remove conditional lint suppression",
                );
            } else if is_inner
                && (attr.path().is_ident("deny")
                    || attr.path().is_ident("forbid")
                    || attr.path().is_ident("warn"))
                && let Ok(list) = attr.meta.require_list()
                && (list.tokens.to_string().contains("warnings")
                    || attr.path().is_ident("forbid")
                    || attr.path().is_ident("warn"))
            {
                let attr_name = attr
                    .path()
                    .get_ident()
                    .map_or_else(|| "lint".to_owned(), ToString::to_string);
                push_diag(
                    self.out,
                    meta,
                    format!(
                        "crate-root lint directive '#![{attr_name}(...)]' overrides controller"
                    ),
                    "remove crate-root lint directive; configure via rattle-gate.toml",
                );
            }
        }
    }

    fn inspect_expect(&mut self, attr: &Attribute, meta: DiagMeta<'_>) {
        if !self.in_tcb {
            push_diag(
                self.out,
                meta,
                "unauthorized #[expect(...)] outside [tcb]",
                "remove #[expect] or fix the lint finding",
            );
            return;
        }
        let body = attr
            .meta
            .require_list()
            .ok()
            .map_or_else(String::new, |l| l.tokens.to_string());
        let lint_allowed = self
            .cfg
            .tcb()
            .allowed_expect_lints
            .iter()
            .any(|lint| body.contains(lint));
        let reason_ok = extract_reason_len(&body) >= self.cfg.tcb().min_expect_reason_chars;
        if !lint_allowed || !reason_ok {
            push_diag(
                self.out,
                meta,
                "TCB #[expect] must target allowed_expect_lints with sufficient reason",
                "add reason >= min_expect_reason_chars for an approved TCB lint",
            );
        }
    }
}

impl<'ast> Visit<'ast> for LintAttrVisitor<'_> {
    fn visit_file(&mut self, node: &'ast File) {
        self.inspect_attrs(&node.attrs);
        visit::visit_file(self, node);
    }
    fn visit_item(&mut self, node: &'ast Item) {
        if let Some(attrs) = crate::graph::walk::item_attrs(node) {
            self.inspect_attrs(attrs);
        }
        visit::visit_item(self, node);
    }
    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if let Some(attrs) = crate::graph::walk::impl_item_attrs(node) {
            self.inspect_attrs(attrs);
        }
        visit::visit_impl_item(self, node);
    }
    fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
        self.inspect_attrs(&node.attrs);
        visit::visit_expr_block(self, node);
    }
}

fn extract_reason_len(body: &str) -> usize {
    let Some((_, after)) = body.split_once("reason") else {
        return 0;
    };
    let Some((_, quoted)) = after.split_once('"') else {
        return 0;
    };
    quoted
        .split_once('"')
        .map_or(0, |(text, _)| text.trim().len())
}
