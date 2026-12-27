use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{Attribute, Expr, File, ImplItem, Item, Meta, Visibility};

use crate::policy::{LayerRole, RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::compute_dual_loc;
use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::{
    DiagMeta, RattleFileInput, RattleWorkspaceFacts, attrs_have_derive_named, encapsulation_checks,
    file_mod_stem, lint_attr_checks, push_diag, tcb_lint_checks,
};

pub(super) fn collect_file_facts(
    crate_name: &str,
    rel_path: &str,
    ast: &File,
    facts: &mut RattleWorkspaceFacts,
) {
    let mod_stem = file_mod_stem(rel_path);
    collect_items_facts(crate_name, rel_path, &mod_stem, &ast.items, facts);
}

fn collect_items_facts(
    crate_name: &str,
    rel_path: &str,
    mod_stem: &str,
    items: &[Item],
    facts: &mut RattleWorkspaceFacts,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let sub_mod = format!("{mod_stem}::{}", m.ident);
                    collect_items_facts(crate_name, rel_path, &sub_mod, inner, facts);
                }
            }
            Item::Enum(en) if matches!(en.vis, Visibility::Public(_)) => {
                let name = en.ident.to_string();
                facts
                    .pub_enums
                    .entry(name.clone())
                    .or_default()
                    .insert((crate_name.to_owned(), mod_stem.to_owned()));
                let variants = facts.pub_enum_variants.entry(name.clone()).or_default();
                for v in &en.variants {
                    variants.insert(v.ident.to_string());
                }
                if attrs_have_derive_named(&en.attrs, &["Error"]) {
                    facts.thiserror_enums.insert(name.clone());
                }
                if en.attrs.iter().any(attr_marks_open_enum) {
                    facts.open_enums.insert(name);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let fn_name = f.sig.ident.to_string();
                facts.prod_fn_names.insert(fn_name.clone());
                if returns_result_type(&f.sig.output) {
                    facts.result_returning_fns.insert(fn_name.clone());
                }
                record_param_clump(rel_path, &fn_name, &f.sig, facts);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let fn_name = f.sig.ident.to_string();
                        facts.prod_fn_names.insert(fn_name.clone());
                        if returns_result_type(&f.sig.output) {
                            facts.result_returning_fns.insert(fn_name.clone());
                        }
                        record_param_clump(rel_path, &fn_name, &f.sig, facts);
                    }
                }
            }
            _ => {}
        }
    }
}

fn returns_result_type(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    if let syn::Type::Path(p) = ty.as_ref() {
        return p
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "Result" || s.ident == "IOResult");
    }
    false
}

fn attr_marks_open_enum(attr: &Attribute) -> bool {
    if !attr.path().is_ident("doc") {
        return false;
    }
    if let Meta::NameValue(nv) = &attr.meta
        && let Expr::Lit(lit) = &nv.value
        && let syn::Lit::Str(s) = &lit.lit
    {
        return s.value().contains("rg:open-enum");
    }
    false
}

fn record_param_clump(
    rel_path: &str,
    fn_name: &str,
    sig: &syn::Signature,
    facts: &mut RattleWorkspaceFacts,
) {
    let mut types: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| {
            let syn::FnArg::Typed(pt) = arg else {
                return None;
            };
            let ty = quote_ty_compact(&pt.ty)?;
            (!is_opaque_ctx_type(&ty)).then_some(ty)
        })
        .collect();
    if types.len() < 3 {
        return;
    }
    types.sort();
    for start in 0..=types.len().saturating_sub(3) {
        if let Some(window) = types.get(start..start + 3) {
            let key = window.to_vec();
            *facts.param_clump_counts.entry(key.clone()).or_insert(0) += 1;
            facts.param_clump_sites.entry(key).or_insert_with(|| {
                (
                    rel_path.to_owned(),
                    sig.ident.span().start().line,
                    fn_name.to_owned(),
                )
            });
        }
    }
}

fn is_opaque_ctx_type(ty: &str) -> bool {
    ty.contains("Context") || ty.contains("Cancel") || ty.contains("Span")
}

fn quote_ty_compact(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Reference(r) => quote_ty_compact(&r.elem).map(|inner| format!("&{inner}")),
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Slice(s) => quote_ty_compact(&s.elem).map(|inner| format!("[{inner}]")),
        _ => None,
    }
}

pub(super) fn check_banned_module_name(
    rel_path: &str,
    cfg: &RattleGateConfig,
    out: &mut Vec<RattleDiagnostic>,
) {
    let norm = crate::policy::normalize_rel_path(rel_path);
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = file_name
        .strip_suffix(".rs")
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    if matches!(stem.as_str(), "lib" | "main" | "build") {
        return;
    }
    let exact_hit = cfg
        .cohesion()
        .banned_module_names
        .iter()
        .any(|b| b.eq_ignore_ascii_case(&stem));
    let stem_hit = crate::policy::is_banned_module_stem(&stem, false);
    if exact_hit || stem_hit {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-COH-001",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: rel_path,
                line: 1,
                col: 1,
            },
            format!("banned catch-all or mechanical chunk module name '{stem}'"),
            "merge back into parent cohesive module or rename by single domain responsibility",
        );
    }
}

pub(super) struct CohesionCheckCtx<'a> {
    pub(super) file: &'a RattleFileInput<'a>,
    pub(super) ast: &'a File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) facts: &'a RattleWorkspaceFacts,
    pub(super) in_tcb: bool,
    pub(super) role: LayerRole,
    pub(super) scip_enums: Option<&'a super::ScipEnumMap>,
}

pub(super) fn check_file_cohesion(ctx: &CohesionCheckCtx<'_>, out: &mut Vec<RattleDiagnostic>) {
    lint_attr_checks::check_lint_attributes(ctx.file.rel_path, ctx.ast, ctx.cfg, ctx.in_tcb, out);
    if ctx.file.is_dedicated_test {
        return;
    }
    check_loc_and_fanout(ctx.file, ctx.ast, ctx.cfg, out);
    tcb_lint_checks::check_tcb_and_unsafe(
        &tcb_lint_checks::TcbCheckInput {
            rel_path: ctx.file.rel_path,
            source: ctx.file.source,
            ast: ctx.ast,
            cfg: ctx.cfg,
            in_tcb: ctx.in_tcb,
        },
        out,
    );
    encapsulation_checks::check_struct_fields_and_enums(
        &encapsulation_checks::EncapCheckInput {
            file: ctx.file,
            ast: ctx.ast,
            cfg: ctx.cfg,
            facts: ctx.facts,
            role: ctx.role,
            scip_enums: ctx.scip_enums,
        },
        out,
    );
    check_nesting(ctx.file.rel_path, ctx.ast, ctx.cfg, out);
}

fn check_loc_and_fanout(
    file: &RattleFileInput<'_>,
    ast: &File,
    cfg: &RattleGateConfig,
    out: &mut Vec<RattleDiagnostic>,
) {
    let norm = crate::policy::normalize_rel_path(file.rel_path);
    let is_comp_root = cfg
        .cohesion()
        .composition_roots
        .iter()
        .any(|p| crate::policy::normalize_rel_path(p) == norm);
    let max_prod = if is_comp_root {
        cfg.cohesion().composition_root_max_prod_loc
    } else {
        cfg.cohesion().max_prod_loc
    };
    let max_fan = if is_comp_root {
        cfg.cohesion().composition_root_max_fan_out
    } else {
        cfg.cohesion().max_module_fan_out
    };
    let (prod_loc, total_loc) = compute_dual_loc(ast, file.source);
    if prod_loc > max_prod {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-COH-002",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: file.rel_path,
                line: 1,
                col: 1,
            },
            format!("cohesion limit exceeded (prod_loc={prod_loc}, max={max_prod})"),
            "split vertical child submodule via pub(super)",
        );
    }
    if total_loc > cfg.cohesion().max_total_loc {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-COH-002",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: file.rel_path,
                line: 1,
                col: 1,
            },
            format!(
                "cohesion limit exceeded (total_loc={total_loc}, max={})",
                cfg.cohesion().max_total_loc
            ),
            "move large test scenarios into tests/integration/",
        );
    }
    let fan_out = collect_external_fanout(ast);
    if fan_out > max_fan {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-COH-002",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: file.rel_path,
                line: 1,
                col: 1,
            },
            format!("cohesion limit exceeded (fan_out={fan_out}, max={max_fan})"),
            "reduce cross-module dependencies behind a narrow facade",
        );
    }
}

fn collect_external_fanout(ast: &File) -> usize {
    let mut targets = BTreeSet::new();
    for item in &ast.items {
        if let Item::Use(u) = item
            && !attrs_have_cfg_test(&u.attrs)
        {
            collect_use_tree_keys(&u.tree, "", &mut targets);
        }
    }
    targets.len()
}

fn collect_use_tree_keys(tree: &syn::UseTree, prefix: &str, out: &mut BTreeSet<String>) {
    match tree {
        syn::UseTree::Path(p) => {
            let seg = p.ident.to_string();
            if prefix.is_empty()
                && matches!(seg.as_str(), "std" | "core" | "alloc" | "self" | "super")
            {
                return;
            }
            let next_prefix = if prefix.is_empty() {
                seg
            } else {
                format!("{prefix}::{seg}")
            };
            if prefix == "crate" {
                out.insert(next_prefix);
                return;
            }
            if !prefix.is_empty() && !next_prefix.starts_with("crate::") {
                out.insert(prefix.to_owned());
                return;
            }
            collect_use_tree_keys(&p.tree, &next_prefix, out);
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_keys(item, prefix, out);
            }
        }
        syn::UseTree::Name(n) => {
            if prefix == "crate" {
                out.insert(format!("crate::{}", n.ident));
            } else if !prefix.is_empty() {
                out.insert(prefix.to_owned());
            }
        }
        syn::UseTree::Rename(r) => {
            if prefix == "crate" {
                out.insert(format!("crate::{}", r.ident));
            } else if !prefix.is_empty() {
                out.insert(prefix.to_owned());
            }
        }
        syn::UseTree::Glob(_) => {
            if !prefix.is_empty() && prefix != "crate" {
                out.insert(prefix.to_owned());
            }
        }
    }
}

pub(super) fn emit_data_clump_diagnostics(
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
) -> Vec<RattleDiagnostic> {
    let mut out = Vec::new();
    for (clump, count) in &facts.param_clump_counts {
        if clump.len() >= cfg.cohesion().data_clump_min_fields
            && *count >= cfg.cohesion().data_clump_min_occurrences
        {
            let (file, line, fn_name) = facts
                .param_clump_sites
                .get(clump)
                .map_or(("workspace", 1, ""), |(f, l, n)| {
                    (f.as_str(), *l, n.as_str())
                });
            push_diag(
                &mut out,
                DiagMeta {
                    rule_id: "RG-COH-005",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file,
                    line,
                    col: 1,
                },
                format!(
                    "data clump ({}) repeated across {count} function signatures (e.g. '{fn_name}')",
                    clump.join(", ")
                ),
                "bundle repeated parameters into a cohesive domain struct",
            );
        }
    }
    out
}

fn check_nesting(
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
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let prev = self.depth;
        self.depth = 0;
        visit::visit_item_fn(self, node);
        self.depth = prev;
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let prev = self.depth;
        self.depth = 0;
        visit::visit_impl_item_fn(self, node);
        self.depth = prev;
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.enter_control(node.if_token.span.start().line);
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.depth = self.depth.saturating_sub(1);
        if let Some((_, el)) = &node.else_branch {
            if matches!(el.as_ref(), syn::Expr::If(_)) {
                self.visit_expr(el);
            } else {
                self.depth += 1;
                self.visit_expr(el);
                self.depth = self.depth.saturating_sub(1);
            }
        }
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
