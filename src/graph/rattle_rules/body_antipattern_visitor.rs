use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, Lit};

use crate::policy::{RattleDiagnostic, RattleExitCode};

use super::{DiagMeta, push_diag};

pub(super) const FLAG_ALLOW_PARSE: u8 = 1 << 0;
pub(super) const FLAG_IN_TCB: u8 = 1 << 1;
pub(super) const FLAG_IN_INIT_TCB: u8 = 1 << 2;
const FLAG_COND: u8 = 1 << 3;
const FLAG_ARITH: u8 = 1 << 4;
const FLAG_CAP_HINT: u8 = 1 << 5;
const FLAG_SEEN_MD_NEW: u8 = 1 << 7;

pub(super) struct BodyAntipatternInput<'a> {
    pub(super) rel_path: &'a str,
    pub(super) block: &'a Block,
    pub(super) line: usize,
    pub(super) max_cap_hint: u64,
    pub(super) mode_flags: u8,
}

pub(super) fn check_block_body_antipatterns(
    input: &BodyAntipatternInput<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let mut visitor = BodyAntipatternVisitor {
        rel_path: input.rel_path,
        max_cap_hint: input.max_cap_hint,
        flags: input.mode_flags,
        seen_md_restore: false,
        out,
    };
    visitor.visit_block(input.block);
    let dropped = (visitor.flags & FLAG_SEEN_MD_NEW) != 0;
    let in_init_tcb = (visitor.flags & FLAG_IN_INIT_TCB) != 0;
    if dropped && !visitor.seen_md_restore && !in_init_tcb {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-RUST-005",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: input.rel_path,
                line: input.line,
                col: 1,
            },
            "ManuallyDrop::new without matching drop/into_inner outside init TCB",
            "manage ownership via scoped lifetimes or Arc",
        );
    }
}

struct BodyAntipatternVisitor<'a> {
    rel_path: &'a str,
    max_cap_hint: u64,
    flags: u8,
    seen_md_restore: bool,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl BodyAntipatternVisitor<'_> {
    const fn has(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    fn set(&mut self, flag: u8, on: bool) {
        if on {
            self.flags |= flag;
        } else {
            self.flags &= !flag;
        }
    }

    fn check_literal(&mut self, lit: &Lit, line: usize, col: usize) {
        match lit {
            Lit::Int(li) => {
                let raw = li.base10_digits();
                let Ok(val) = raw.parse::<i128>() else {
                    return;
                };
                let is_hex_tcb = self.has(FLAG_IN_TCB) && li.token().to_string().starts_with("0x");
                if is_hex_tcb || matches!(val, -1..=1) {
                    return;
                }
                if self.has(FLAG_CAP_HINT)
                    && val > 0
                    && u64::try_from(val).is_ok_and(|u| u <= self.max_cap_hint)
                {
                    return;
                }
                if val == 2 && (self.has(FLAG_ARITH) || self.has(FLAG_COND)) {
                    return;
                }
                if self.has(FLAG_COND) || self.has(FLAG_ARITH) {
                    push_diag(
                        self.out,
                        DiagMeta {
                            rule_id: "RG-RUST-001",
                            exit_code: RattleExitCode::ArchOrAntipattern.code(),
                            file: self.rel_path,
                            line,
                            col,
                        },
                        format!("undeclared magic integer literal '{raw}'"),
                        "inject via typed Config field or domain-named const",
                    );
                }
            }
            Lit::Float(lf) => {
                let raw = lf.base10_digits();
                if matches!(raw, "0.0" | "1.0" | "-1.0" | "0." | "1.") {
                    return;
                }
                if self.has(FLAG_COND) || self.has(FLAG_ARITH) {
                    push_diag(
                        self.out,
                        DiagMeta {
                            rule_id: "RG-RUST-001",
                            exit_code: RattleExitCode::ArchOrAntipattern.code(),
                            file: self.rel_path,
                            line,
                            col,
                        },
                        format!("undeclared magic float literal '{raw}'"),
                        "extract into domain-named const or Config field",
                    );
                }
            }
            Lit::Str(ls) => {
                let val = ls.value();
                if looks_hardcoded_path_or_url(&val) {
                    push_diag(
                        self.out,
                        DiagMeta {
                            rule_id: "RG-RUST-001",
                            exit_code: RattleExitCode::ArchOrAntipattern.code(),
                            file: self.rel_path,
                            line,
                            col,
                        },
                        format!("hardcoded path/endpoint literal '{val}'"),
                        "inject runtime endpoint or path via validated Config",
                    );
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for BodyAntipatternVisitor<'_> {
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let prev = self.has(FLAG_COND);
        self.set(FLAG_COND, true);
        self.visit_expr(&node.cond);
        self.set(FLAG_COND, prev);
        self.visit_block(&node.then_branch);
        if let Some((_, el)) = &node.else_branch {
            self.visit_expr(el);
        }
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let str_or_int_arms = node
            .arms
            .iter()
            .filter(|arm| pat_has_str_or_int_lit(&arm.pat))
            .count();
        if !self.has(FLAG_ALLOW_PARSE) && str_or_int_arms >= 2 {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-RUST-004",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: self.rel_path,
                    line: node.match_token.span.start().line,
                    col: node.match_token.span.start().column + 1,
                },
                format!("stringly-typed or sentinel branching ({str_or_int_arms} literal arms)"),
                "parse at ingress boundary into a closed domain enum",
            );
        }
        let prev = self.has(FLAG_COND);
        self.set(FLAG_COND, true);
        self.visit_expr(&node.expr);
        for arm in &node.arms {
            self.set(FLAG_COND, !self.has(FLAG_ALLOW_PARSE));
            self.visit_pat(&arm.pat);
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            if matches!(arm.body.as_ref(), Expr::Lit(_)) {
                self.set(FLAG_COND, true);
            } else {
                self.set(FLAG_COND, prev);
            }
            self.visit_expr(&arm.body);
        }
        self.set(FLAG_COND, prev);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        let arith = matches!(
            node.op,
            BinOp::Mul(_) | BinOp::Div(_) | BinOp::Rem(_) | BinOp::Shl(_) | BinOp::Shr(_)
        );
        let prev = self.has(FLAG_ARITH);
        self.set(FLAG_ARITH, prev || arith);
        self.visit_expr(&node.left);
        self.visit_expr(&node.right);
        self.set(FLAG_ARITH, prev);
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
            let line = ep.span().start().line;
            if !self.has(FLAG_IN_INIT_TCB)
                && matches!(
                    joined.as_str(),
                    "Box::leak"
                        | "Vec::leak"
                        | "String::leak"
                        | "mem::forget"
                        | "std::mem::forget"
                        | "core::mem::forget"
                )
            {
                push_diag(
                    self.out,
                    DiagMeta {
                        rule_id: "RG-RUST-005",
                        exit_code: RattleExitCode::ArchOrAntipattern.code(),
                        file: self.rel_path,
                        line,
                        col: 1,
                    },
                    format!("lifetime/drop bypass '{joined}' outside init TCB"),
                    "use scoped lifetimes or Arc",
                );
            }
            if joined.ends_with("ManuallyDrop::new") {
                self.set(FLAG_SEEN_MD_NEW, true);
            }
            if joined.ends_with("ManuallyDrop::drop")
                || joined.ends_with("ManuallyDrop::into_inner")
            {
                self.seen_md_restore = true;
            }
            if joined.contains("with_capacity") {
                let prev = self.has(FLAG_CAP_HINT);
                self.set(FLAG_CAP_HINT, true);
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                self.set(FLAG_CAP_HINT, prev);
                return;
            }
            if joined.ends_with("Duration::from_secs")
                || joined.ends_with("Duration::from_millis")
                || joined.ends_with("Duration::from_micros")
                || joined.ends_with("Duration::from_nanos")
            {
                let prev = self.has(FLAG_COND);
                self.set(FLAG_COND, true);
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                self.set(FLAG_COND, prev);
                return;
            }
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
        self.check_literal(
            &node.lit,
            node.lit.span().start().line,
            node.lit.span().start().column + 1,
        );
    }
}

fn pat_has_str_or_int_lit(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Lit(l) => matches!(l.lit, Lit::Str(_) | Lit::Int(_)),
        syn::Pat::Or(o) => o.cases.iter().any(pat_has_str_or_int_lit),
        _ => false,
    }
}

fn looks_hardcoded_path_or_url(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    let prefixes = [
        "c:\\", "d:\\", "/users/", "/home/", "/etc/", "/tmp/", "http://", "https://", "ws://",
        "wss://",
    ];
    prefixes.iter().any(|p| lower.starts_with(p))
        || lower == "localhost"
        || lower.starts_with("127.0.0.1")
}
