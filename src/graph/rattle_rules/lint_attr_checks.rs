use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, File, Meta};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::normalize::for_each_effective_meta;
use super::super::rules::parse_expect_list;
use super::{DiagMeta, push_diag};

pub(super) fn check_lint_attributes(
    rel_path: &str,
    ast: &File,
    cfg: &RattleGateConfig,
    in_tcb: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    let mut v = EffectiveLintVisitor {
        rel_path,
        cfg,
        in_tcb,
        out,
    };
    v.visit_file(ast);
}

struct EffectiveLintVisitor<'a> {
    rel_path: &'a str,
    cfg: &'a RattleGateConfig,
    in_tcb: bool,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl EffectiveLintVisitor<'_> {
    fn inspect_one(&mut self, attr: &Attribute) {
        for_each_effective_meta(std::slice::from_ref(attr), |style, line, meta| {
            let meta_diag = DiagMeta {
                rule_id: "RG-TRUST-004",
                exit_code: RattleExitCode::TrustViolation.code(),
                file: self.rel_path,
                line,
                col: attr.span().start().column + 1,
            };
            let path = meta.path();
            if path.is_ident("allow") || path.segments.last().is_some_and(|s| s.ident == "allow") {
                push_diag(
                    self.out,
                    meta_diag,
                    "unauthorized #[allow(...)] attribute",
                    "remove suppression attribute and resolve underlying defect",
                );
            } else if path.is_ident("expect")
                || path.segments.last().is_some_and(|s| s.ident == "expect")
            {
                self.inspect_expect(meta, meta_diag);
            } else if matches!(style, syn::AttrStyle::Inner(_))
                && (path.is_ident("deny") || path.is_ident("forbid") || path.is_ident("warn"))
                && let Meta::List(list) = meta
            {
                let txt = list.tokens.to_string();
                let is_warnings = txt.split(',').any(|p| p.trim() == "warnings");
                if is_warnings || path.is_ident("warn") {
                    let attr_name = path
                        .get_ident()
                        .map_or_else(|| "lint".to_owned(), ToString::to_string);
                    push_diag(
                        self.out,
                        meta_diag,
                        format!(
                            "crate-root lint directive '#![{attr_name}(...)]' overrides controller"
                        ),
                        "remove crate-root lint directive; configure via rattle-gate.toml",
                    );
                }
            }
        });
    }

    fn inspect_expect(&mut self, meta: &Meta, diag_meta: DiagMeta<'_>) {
        if !self.in_tcb {
            push_diag(
                self.out,
                diag_meta,
                "unauthorized #[expect(...)] outside [tcb]",
                "remove #[expect] or fix the lint finding",
            );
            return;
        }
        let Some((has_reason, lints)) = parse_expect_list(meta) else {
            push_diag(
                self.out,
                diag_meta,
                "TCB #[expect] must list lints with sufficient reason",
                "add reason >= min_expect_reason_chars for approved TCB lint",
            );
            return;
        };
        let allowed = &self.cfg.tcb().allowed_expect_lints;
        let all_allowed = !lints.is_empty() && lints.iter().all(|l| allowed.iter().any(|a| a == l));
        let body = meta
            .require_list()
            .ok()
            .map_or_else(String::new, |l| l.tokens.to_string());
        let reason_ok =
            has_reason && extract_reason_len(&body) >= self.cfg.tcb().min_expect_reason_chars;
        if !all_allowed || !reason_ok {
            push_diag(
                self.out,
                diag_meta,
                "TCB #[expect] must target ONLY allowed_expect_lints with sufficient reason",
                "restrict #[expect] to approved TCB lints with reason >= min_expect_reason_chars",
            );
        }
    }
}

impl<'ast> Visit<'ast> for EffectiveLintVisitor<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        self.inspect_one(node);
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
