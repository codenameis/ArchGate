use syn::spanned::Spanned;
use syn::{File, ImplItem, Item, Type, Visibility};

use crate::policy::{LayerRole, RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::body_antipattern_visitor::{
    BodyAntipatternInput, FLAG_ALLOW_PARSE, FLAG_IN_INIT_TCB, FLAG_IN_TCB,
    check_block_body_antipatterns,
};
use super::{DiagMeta, RattleFileInput, RattleWorkspaceFacts, push_diag};

const NOISE_CONST_EXACT: [&str; 14] = [
    "ZERO",
    "ONE",
    "TWO",
    "THREE",
    "FOUR",
    "FIVE",
    "TEN",
    "HUNDRED",
    "THOUSAND",
    "EMPTY",
    "EMPTY_STR",
    "EMPTY_STRING",
    "TRUE_VAL",
    "FALSE_VAL",
];

pub(super) fn collect_struct_facts(ast: &File, facts: &mut RattleWorkspaceFacts) {
    collect_structs_in_items(&ast.items, facts);
}

fn collect_structs_in_items(items: &[Item], facts: &mut RattleWorkspaceFacts) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_structs_in_items(inner, facts);
                }
            }
            Item::Struct(st) => {
                facts
                    .struct_field_counts
                    .insert(st.ident.to_string(), st.fields.len());
            }
            _ => {}
        }
    }
}

pub(super) struct AntipatternInput<'a> {
    pub(super) file: &'a RattleFileInput<'a>,
    pub(super) ast: &'a File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) facts: &'a RattleWorkspaceFacts,
    pub(super) in_tcb: bool,
    pub(super) in_init_tcb: bool,
    pub(super) role: LayerRole,
}

pub(super) fn check_file_antipatterns(
    input: &AntipatternInput<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let ctx = AntipatternCtx {
        rel_path: input.file.rel_path,
        cfg: input.cfg,
        facts: input.facts,
        in_tcb: input.in_tcb,
        in_init_tcb: input.in_init_tcb,
        role: input.role,
    };
    check_items(&input.ast.items, &ctx, out);
}

struct AntipatternCtx<'a> {
    rel_path: &'a str,
    cfg: &'a RattleGateConfig,
    facts: &'a RattleWorkspaceFacts,
    in_tcb: bool,
    in_init_tcb: bool,
    role: LayerRole,
}

fn check_items(items: &[Item], ctx: &AntipatternCtx<'_>, out: &mut Vec<RattleDiagnostic>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    check_items(inner, ctx, out);
                }
            }
            Item::Const(c) => check_noise_const(ctx.rel_path, c, out),
            Item::Impl(imp) => check_impl_item(imp, ctx, out),
            Item::Struct(st) => check_struct_antipatterns(st, ctx, out),
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                ctx.check_fn(&f.sig, &f.block, &f.vis, false, out);
            }
            _ => {}
        }
    }
}

fn check_noise_const(rel_path: &str, c: &syn::ItemConst, out: &mut Vec<RattleDiagnostic>) {
    let ident = c.ident.to_string();
    let is_noise = NOISE_CONST_EXACT.contains(&ident.as_str())
        || ident.starts_with("MAGIC_")
        || ident.starts_with("NUM_")
        || ident.starts_with("CONST_")
        || ident.starts_with("VAL_")
            && ident
                .strip_prefix("VAL_")
                .is_some_and(|rest| rest.chars().all(|ch| ch.is_ascii_digit()));
    let numeric_suffix = ["MAGIC_", "NUM_", "CONST_"].iter().any(|p| {
        ident
            .strip_prefix(p)
            .is_some_and(|r| !r.is_empty() && r.chars().all(|ch| ch.is_ascii_digit()))
    });
    if is_noise || numeric_suffix {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-RUST-002",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: rel_path,
                line: c.ident.span().start().line,
                col: c.ident.span().start().column + 1,
            },
            format!("meaningless noise constant '{ident}'"),
            "use allowed identity literal inline or rename after domain invariant",
        );
    }
}

fn check_impl_item(imp: &syn::ItemImpl, ctx: &AntipatternCtx<'_>, out: &mut Vec<RattleDiagnostic>) {
    let self_name = type_ident_name(&imp.self_ty);
    let is_parse_trait = imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        let last = path.segments.last().map(|s| s.ident.to_string());
        matches!(last.as_deref(), Some("FromStr" | "TryFrom" | "Deserialize"))
    });
    if let Some((_, path, _)) = &imp.trait_
        && let Some(last) = path.segments.last()
        && matches!(last.ident.to_string().as_str(), "Deref" | "DerefMut")
    {
        let fields = ctx
            .facts
            .struct_field_counts
            .get(&self_name)
            .copied()
            .unwrap_or(0);
        let is_mut = last.ident == "DerefMut";
        let allowed = !is_mut
            && fields <= 1
            && ctx
                .cfg
                .rust_antipatterns()
                .allowed_deref_types
                .iter()
                .any(|t| t == &self_name);
        if !allowed {
            push_diag(
                out,
                DiagMeta {
                    rule_id: "RG-RUST-003",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: ctx.rel_path,
                    line: path.span().start().line,
                    col: path.span().start().column + 1,
                },
                format!("forbidden '{}' on domain struct '{self_name}'", last.ident),
                "use explicit composition method or AsRef/Borrow",
            );
        }
    }
    for ii in &imp.items {
        if let ImplItem::Fn(f) = ii
            && !attrs_have_cfg_test(&f.attrs)
            && !f.attrs.iter().any(is_test_fn_attr)
        {
            ctx.check_fn(&f.sig, &f.block, &f.vis, is_parse_trait, out);
        }
    }
}

fn check_struct_antipatterns(
    st: &syn::ItemStruct,
    ctx: &AntipatternCtx<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let refcell_allowed = ctx
        .cfg
        .rust_antipatterns()
        .allowed_refcell_modules
        .iter()
        .any(|m| ctx.rel_path.contains(m.as_str()));
    for field in &st.fields {
        let ty_str = compact_type(&field.ty);
        if !refcell_allowed && ty_str.contains("RefCell") {
            push_diag(
                out,
                DiagMeta {
                    rule_id: "RG-RUST-006",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: ctx.rel_path,
                    line: field.span().start().line,
                    col: field.span().start().column + 1,
                },
                format!(
                    "RefCell interior mutability in domain struct '{}'",
                    st.ident
                ),
                "pass explicit '&mut' or split disjoint borrow fields",
            );
        }
        let exposed = matches!(field.vis, Visibility::Public(_))
            || matches!(&field.vis, Visibility::Restricted(r) if r.path.is_ident("crate"));
        if exposed && is_god_arc_mutex(&field.ty, ctx) {
            push_diag(
                out,
                DiagMeta {
                    rule_id: "RG-RUST-007",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: ctx.rel_path,
                    line: field.span().start().line,
                    col: field.span().start().column + 1,
                },
                format!("cross-module god lock '{ty_str}' exposed on '{}'", st.ident),
                "partition shared state or encapsulate behind a message-passing handle",
            );
        }
    }
}

impl AntipatternCtx<'_> {
    fn check_fn(
        &self,
        sig: &syn::Signature,
        block: &syn::Block,
        vis: &Visibility,
        is_parse_trait: bool,
        out: &mut Vec<RattleDiagnostic>,
    ) {
        let line = sig.span().start().line;
        check_generic_bloat(sig, block, vis, self, out);
        check_god_lock_params(sig, vis, self, out);
        let mut mode_flags = 0u8;
        if is_parse_trait || self.role == LayerRole::IngressParser {
            mode_flags |= FLAG_ALLOW_PARSE;
        }
        if self.in_tcb {
            mode_flags |= FLAG_IN_TCB;
        }
        if self.in_init_tcb {
            mode_flags |= FLAG_IN_INIT_TCB;
        }
        check_block_body_antipatterns(
            &BodyAntipatternInput {
                rel_path: self.rel_path,
                block,
                line,
                max_cap_hint: self.cfg.rust_antipatterns().max_capacity_hint_literal,
                mode_flags,
            },
            out,
        );
    }
}

fn check_generic_bloat(
    sig: &syn::Signature,
    block: &syn::Block,
    vis: &Visibility,
    ctx: &AntipatternCtx<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let body_loc = block
        .span()
        .end()
        .line
        .saturating_sub(block.span().start().line)
        + 1;
    let has_type_params = sig
        .generics
        .params
        .iter()
        .any(|p| matches!(p, syn::GenericParam::Type(_)))
        || sig.inputs.iter().any(
            |arg| matches!(arg, syn::FnArg::Typed(pt) if matches!(*pt.ty, Type::ImplTrait(_))),
        );
    let call_sites = ctx
        .facts
        .tramp
        .call_sites
        .get(&sig.ident.to_string())
        .copied()
        .unwrap_or(0);
    let is_thin_wrapper = body_loc <= ctx.cfg.rust_antipatterns().max_thin_generic_wrapper_loc;
    let is_exposed = matches!(vis, Visibility::Public(_))
        || matches!(vis, Visibility::Restricted(r) if r.path.is_ident("crate"));
    if has_type_params
        && !ctx.in_tcb
        && !is_thin_wrapper
        && (is_exposed || call_sites >= 2)
        && (body_loc > ctx.cfg.rust_antipatterns().max_generic_fn_loc
            || block.stmts.len() > ctx.cfg.rust_antipatterns().max_generic_fn_stmts)
    {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-RUST-008",
                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                file: ctx.rel_path,
                line: sig.span().start().line,
                col: 1,
            },
            format!(
                "monomorphization bloat in generic fn '{}' ({body_loc} LOC, {} stmts)",
                sig.ident,
                block.stmts.len()
            ),
            "extract non-generic inner fn and keep generic wrapper thin",
        );
    }
}

fn check_god_lock_params(
    sig: &syn::Signature,
    vis: &Visibility,
    ctx: &AntipatternCtx<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let exposed = matches!(vis, Visibility::Public(_))
        || matches!(vis, Visibility::Restricted(r) if r.path.is_ident("crate"));
    if !exposed {
        return;
    }
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && is_god_arc_mutex(&pt.ty, ctx)
        {
            push_diag(
                out,
                DiagMeta {
                    rule_id: "RG-RUST-007",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: ctx.rel_path,
                    line: pt.span().start().line,
                    col: pt.span().start().column + 1,
                },
                format!("cross-module god lock parameter in '{}'", sig.ident),
                "encapsulate shared state behind a narrow handle",
            );
        }
    }
}

fn is_god_arc_mutex(ty: &Type, ctx: &AntipatternCtx<'_>) -> bool {
    let Some(inner_ident) = extract_arc_lock_inner_ident(ty) else {
        return false;
    };
    ctx.facts
        .struct_field_counts
        .get(&inner_ident)
        .is_some_and(|&n| n > ctx.cfg.rust_antipatterns().max_god_mutex_fields)
}

fn extract_arc_lock_inner_ident(ty: &Type) -> Option<String> {
    let Type::Path(tp) = ty else {
        return None;
    };
    let last = tp.path.segments.last()?;
    if last.ident != "Arc" {
        return None;
    }
    let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
        return None;
    };
    let lock_ty = ab.args.iter().find_map(|a| match a {
        syn::GenericArgument::Type(t) => Some(t),
        _ => None,
    })?;
    let Type::Path(lock_path) = lock_ty else {
        return None;
    };
    let lock_seg = lock_path.path.segments.last()?;
    if !matches!(lock_seg.ident.to_string().as_str(), "Mutex" | "RwLock") {
        return None;
    }
    let syn::PathArguments::AngleBracketed(inner_ab) = &lock_seg.arguments else {
        return None;
    };
    let inner_ty = inner_ab.args.iter().find_map(|a| match a {
        syn::GenericArgument::Type(t) => Some(t),
        _ => None,
    })?;
    let Type::Path(inner_path) = inner_ty else {
        return None;
    };
    inner_path.path.segments.last().map(|s| s.ident.to_string())
}

fn type_ident_name(ty: &Type) -> String {
    match ty {
        Type::Path(p) => p
            .path
            .segments
            .last()
            .map_or_else(String::new, |s| s.ident.to_string()),
        _ => String::new(),
    }
}

fn compact_type(ty: &Type) -> String {
    match ty {
        Type::Path(p) => p
            .path
            .segments
            .iter()
            .map(|seg| match &seg.arguments {
                syn::PathArguments::AngleBracketed(args) => {
                    let inner: Vec<String> = args
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            syn::GenericArgument::Type(t) => Some(compact_type(t)),
                            _ => None,
                        })
                        .collect();
                    format!("{}<{}>", seg.ident, inner.join(","))
                }
                _ => seg.ident.to_string(),
            })
            .collect::<Vec<_>>()
            .join("::"),
        Type::Reference(r) => format!("&{}", compact_type(&r.elem)),
        _ => String::new(),
    }
}
