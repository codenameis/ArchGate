use std::collections::BTreeSet;

use syn::{Attribute, Expr, File, ImplItem, Item, Meta, Visibility};

use crate::policy::{LayerRole, RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::{
    DiagMeta, RattleFileInput, RattleWorkspaceFacts, attrs_have_derive_named, encapsulation_checks,
    file_mod_stem, lint_attr_checks, nesting_checks, push_diag, tcb_lint_checks,
};

const BANNED_SUFFIXES: [&str; 6] = [
    "_utils", "_helpers", "_common", "_types", "_misc", "_manager",
];

pub(super) fn collect_file_facts(rel_path: &str, ast: &File, facts: &mut RattleWorkspaceFacts) {
    let mod_stem = file_mod_stem(rel_path);
    for item in &ast.items {
        match item {
            Item::Enum(en) if matches!(en.vis, Visibility::Public(_)) => {
                let name = en.ident.to_string();
                facts.pub_enums.insert(name.clone(), mod_stem.clone());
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
                facts.prod_fn_names.insert(f.sig.ident.to_string());
                record_param_clump(&f.sig, facts);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        facts.prod_fn_names.insert(f.sig.ident.to_string());
                        record_param_clump(&f.sig, facts);
                    }
                }
            }
            _ => {}
        }
    }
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

fn record_param_clump(sig: &syn::Signature, facts: &mut RattleWorkspaceFacts) {
    let mut types: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| {
            let syn::FnArg::Typed(pt) = arg else {
                return None;
            };
            let ty = quote_ty_compact(&pt.ty);
            (!is_opaque_ctx_type(&ty)).then_some(ty)
        })
        .collect();
    if types.len() < 3 {
        return;
    }
    types.sort();
    for start in 0..=types.len().saturating_sub(3) {
        if let Some(window) = types.get(start..start + 3) {
            *facts.param_clump_counts.entry(window.to_vec()).or_insert(0) += 1;
        }
    }
}

fn is_opaque_ctx_type(ty: &str) -> bool {
    ty.contains("Context") || ty.contains("Cancel") || ty.contains("Span")
}

fn quote_ty_compact(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(r) => format!("&{}", quote_ty_compact(&r.elem)),
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map_or_else(|| "?".to_owned(), |s| s.ident.to_string()),
        syn::Type::Slice(s) => format!("[{}]", quote_ty_compact(&s.elem)),
        _ => "other".to_owned(),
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
    let suffix_hit = BANNED_SUFFIXES.iter().any(|suf| stem.ends_with(suf));
    if exact_hit || suffix_hit {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-COH-001",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: rel_path,
                line: 1,
                col: 1,
            },
            format!("banned catch-all module name '{stem}'"),
            "rename or split vertically by single domain responsibility",
        );
    }
}

pub(super) fn check_file_cohesion(
    file: &RattleFileInput<'_>,
    ast: &File,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    (in_tcb, role): (bool, LayerRole),
    out: &mut Vec<RattleDiagnostic>,
) {
    lint_attr_checks::check_lint_attributes(file.rel_path, ast, cfg, in_tcb, out);
    if file.is_dedicated_test {
        return;
    }
    check_loc_and_fanout(file, ast, cfg, out);
    tcb_lint_checks::check_tcb_and_unsafe(file.rel_path, file.source, ast, cfg, in_tcb, out);
    encapsulation_checks::check_struct_fields_and_enums(file.rel_path, ast, cfg, facts, role, out);
    nesting_checks::check_nesting(file.rel_path, ast, cfg, out);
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
    let total_loc = file.source.lines().count();
    let prod_loc = count_prod_loc(file.source);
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

fn count_prod_loc(src: &str) -> usize {
    let mut prod = 0usize;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if !trimmed.is_empty() && !trimmed.starts_with("//") {
            prod += 1;
        }
    }
    prod
}

fn collect_external_fanout(ast: &File) -> usize {
    let mut targets = BTreeSet::new();
    for item in &ast.items {
        if let Item::Use(u) = item
            && !attrs_have_cfg_test(&u.attrs)
            && let Some(key) = use_tree_root_key(&u.tree)
        {
            targets.insert(key);
        }
    }
    targets.len()
}

fn use_tree_root_key(tree: &syn::UseTree) -> Option<String> {
    match tree {
        syn::UseTree::Path(p) => {
            let root = p.ident.to_string();
            if matches!(root.as_str(), "std" | "core" | "alloc" | "self" | "super") {
                return None;
            }
            if root == "crate" {
                if let syn::UseTree::Path(next) = &*p.tree {
                    return Some(format!("crate::{}", next.ident));
                }
                if let syn::UseTree::Name(n) = &*p.tree {
                    return Some(format!("crate::{}", n.ident));
                }
                return None;
            }
            Some(root)
        }
        _ => None,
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
            push_diag(
                &mut out,
                DiagMeta {
                    rule_id: "RG-COH-005",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: "workspace",
                    line: 1,
                    col: 1,
                },
                format!(
                    "data clump ({}) repeated across {count} function signatures",
                    clump.join(", ")
                ),
                "bundle repeated parameters into a cohesive domain struct",
            );
        }
    }
    out
}
