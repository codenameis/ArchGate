use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, File, Meta};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::attrs_have_cfg_test;
use super::{DiagMeta, push_diag};

pub(super) struct TcbCheckInput<'a> {
    pub(super) rel_path: &'a str,
    pub(super) source: &'a str,
    pub(super) ast: &'a File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) in_tcb: bool,
}

pub(super) fn check_tcb_and_unsafe(input: &TcbCheckInput<'_>, out: &mut Vec<RattleDiagnostic>) {
    let lines: Vec<&str> = input.source.lines().collect();
    let mut visitor = TcbVisitor {
        rel_path: input.rel_path,
        lines: &lines,
        cfg: input.cfg,
        in_tcb: input.in_tcb,
        out,
    };
    visitor.visit_file(input.ast);
}

struct TcbVisitor<'a> {
    rel_path: &'a str,
    lines: &'a [&'a str],
    cfg: &'a RattleGateConfig,
    in_tcb: bool,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl TcbVisitor<'_> {
    fn emit_outside_tcb(&mut self, line: usize, col: usize, kind: &str) {
        push_diag(
            self.out,
            DiagMeta {
                rule_id: "RG-TCB-001",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: self.rel_path,
                line,
                col,
            },
            format!("unsafe/FFI construct '{kind}' outside isolated TCB boundary"),
            "encapsulate inside approved leaf TCB module",
        );
    }

    fn has_safety_comment(&self, line_1based: usize) -> bool {
        let mut idx = line_1based.saturating_sub(2);
        while let Some(text) = self.lines.get(idx) {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                if idx == 0 {
                    break;
                }
                idx -= 1;
                continue;
            }
            if let Some(after) = trimmed.strip_prefix("// SAFETY:") {
                return after.trim().len() >= self.cfg.tcb().min_safety_comment_chars;
            }
            if trimmed.starts_with("//") {
                if idx == 0 {
                    break;
                }
                idx -= 1;
                continue;
            }
            break;
        }
        false
    }
    fn check_fn_sig_and_attrs(&mut self, sig: &syn::Signature, attrs: &[Attribute]) {
        let line = sig.span().start().line;
        if sig.unsafety.is_some() {
            if !self.in_tcb {
                self.emit_outside_tcb(line, 1, "unsafe fn");
            } else if !attrs.iter().any(attr_has_safety_heading) {
                push_diag(
                    self.out,
                    DiagMeta {
                        rule_id: "RG-TCB-001",
                        exit_code: RattleExitCode::ArchOrAntipattern.code(),
                        file: self.rel_path,
                        line,
                        col: 1,
                    },
                    "TCB unsafe fn missing '/// # Safety' documentation",
                    "document exact caller preconditions under # Safety",
                );
            }
        }
        if sig.abi.is_some() && !self.in_tcb {
            self.emit_outside_tcb(line, 1, "extern ABI fn");
        }
        if has_exported_ffi_attr(attrs) && !self.in_tcb {
            self.emit_outside_tcb(line, 1, "exported_ffi_symbol");
        }
    }
}

fn has_exported_ffi_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if a.path().is_ident("no_mangle") || a.path().is_ident("export_name") {
            return true;
        }
        if a.path().is_ident("unsafe")
            && let Meta::List(list) = &a.meta
        {
            let txt = list.tokens.to_string();
            return txt.starts_with("no_mangle") || txt.starts_with("export_name");
        }
        false
    })
}

impl<'ast> Visit<'ast> for TcbVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.check_fn_sig_and_attrs(&node.sig, &node.attrs);
        visit::visit_item_fn(self, node);
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.check_fn_sig_and_attrs(&node.sig, &node.attrs);
        visit::visit_impl_item_fn(self, node);
    }
    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.check_fn_sig_and_attrs(&node.sig, &node.attrs);
        visit::visit_trait_item_fn(self, node);
    }
    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        if !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "union");
        }
        visit::visit_item_union(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if !self.in_tcb
            && let Expr::Path(ep) = &*node.func
            && let Some(last) = ep.path.segments.last()
            && matches!(
                last.ident.to_string().as_str(),
                "transmute" | "transmute_copy"
            )
        {
            self.emit_outside_tcb(ep.span().start().line, 1, "mem::transmute");
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        if !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "extern block");
        }
    }
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if node.unsafety.is_some() && !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "unsafe impl");
        }
        visit::visit_item_impl(self, node);
    }
    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if node.unsafety.is_some() && !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "unsafe trait");
        }
        visit::visit_item_trait(self, node);
    }
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(node.mutability, syn::StaticMutability::Mut(_)) && !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "static mut");
        }
        visit::visit_item_static(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node.path.segments.last().map(|s| s.ident.to_string());
        if matches!(name.as_deref(), Some("asm" | "global_asm" | "naked_asm")) && !self.in_tcb {
            self.emit_outside_tcb(node.span().start().line, 1, "inline_asm");
        }
        visit::visit_macro(self, node);
    }
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        let line = node.unsafe_token.span.start().line;
        let col = node.unsafe_token.span.start().column + 1;
        if self.in_tcb {
            let meta = DiagMeta {
                rule_id: "RG-TCB-001",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: self.rel_path,
                line,
                col,
            };
            if self.cfg.tcb().require_safety_comment && !self.has_safety_comment(line) {
                push_diag(
                    self.out,
                    meta,
                    "TCB unsafe block missing preceding '// SAFETY:' invariant",
                    "add '// SAFETY: <>=16 chars invariant>' directly above unsafe block",
                );
            }
            if self.cfg.tcb().single_unsafe_op_per_block && node.block.stmts.len() > 1 {
                push_diag(
                    self.out,
                    DiagMeta {
                        rule_id: "RG-TCB-001",
                        exit_code: RattleExitCode::ArchOrAntipattern.code(),
                        file: self.rel_path,
                        line,
                        col,
                    },
                    "TCB unsafe block contains multiple statements",
                    "split into single-operation unsafe blocks with individual SAFETY proofs",
                );
            }
        } else {
            self.emit_outside_tcb(line, col, "unsafe block");
        }
        visit::visit_expr_unsafe(self, node);
    }
}

fn attr_has_safety_heading(attr: &Attribute) -> bool {
    if attr.path().is_ident("doc")
        && let Meta::NameValue(nv) = &attr.meta
        && let Expr::Lit(lit) = &nv.value
        && let syn::Lit::Str(s) = &lit.lit
    {
        return s.value().contains("# Safety");
    }
    false
}
