use std::collections::{BTreeMap, BTreeSet};

use syn::{Expr, Pat};

use super::super::hygiene_rules::is_string_type;
use super::utf8_scan::{collect_assign_lhs_paths, collect_cond_let_idents, collect_pat_idents};

#[derive(Default, Clone)]
pub(super) struct RmSets {
    pub(super) string_vars: BTreeSet<String>,
    pub(super) utf8_guarded_vars: BTreeSet<String>,
    pub(super) safe_utf8_indices: BTreeMap<String, BTreeSet<String>>,
    pub(super) closure_params: BTreeSet<String>,
    pub(super) active_guards: BTreeSet<String>,
    pub(super) shadowed_guards: BTreeSet<String>,
    pub(super) strong_clones: BTreeSet<String>,
    shadowed_names: BTreeSet<String>,
    pub(super) reassigned_outer: BTreeSet<String>,
}

pub(super) fn invalidate_utf8(sets: &mut RmSets, name: &str) {
    let prefix = format!("{name}.");
    sets.utf8_guarded_vars
        .retain(|k| k != name && !k.starts_with(&prefix));
    sets.safe_utf8_indices
        .retain(|k, _| k != name && !k.starts_with(&prefix));
    for indices in sets.safe_utf8_indices.values_mut() {
        indices.remove(name);
    }
}

pub(super) fn enter_rm_inner(sets: &mut RmSets) -> RmSets {
    let saved = sets.clone();
    sets.shadowed_names.clear();
    sets.reassigned_outer.clear();
    saved
}

pub(super) fn replay_rm_reassigned(sets: &mut RmSets, inner_mut: BTreeSet<String>) {
    for name in inner_mut {
        invalidate_utf8(sets, &name);
        let root = name.split('.').next().unwrap_or(&name);
        if !sets.shadowed_names.contains(root) {
            sets.reassigned_outer.insert(name);
        }
    }
}

pub(super) fn shadow_rm_pat(sets: &mut RmSets, pat: &Pat, drop_str: bool) {
    let mut ids = Vec::new();
    collect_pat_idents(pat, &mut ids);
    for id in ids {
        invalidate_utf8(sets, &id);
        if drop_str {
            sets.string_vars.remove(&id);
        }
        if sets.active_guards.contains(&id) {
            sets.shadowed_guards.insert(id.clone());
        }
        sets.shadowed_names.insert(id);
    }
}

pub(super) fn shadow_rm_let_ids(sets: &mut RmSets, cond: &Expr) {
    let mut let_ids = Vec::new();
    collect_cond_let_idents(cond, &mut let_ids);
    for id in let_ids {
        invalidate_utf8(sets, &id);
        if sets.active_guards.contains(&id) {
            sets.shadowed_guards.insert(id.clone());
        }
        sets.shadowed_names.insert(id);
    }
}

pub(super) fn record_rm_mut_target(sets: &mut RmSets, target: &str) {
    let root = target.split('.').next().unwrap_or(target);
    let shadowed = sets.shadowed_names.contains(root);
    invalidate_utf8(sets, target);
    if !shadowed {
        sets.reassigned_outer.insert(target.to_owned());
    }
}

pub(super) fn record_rm_assign(sets: &mut RmSets, lhs: &Expr) {
    let mut names = Vec::new();
    collect_assign_lhs_paths(lhs, &mut names);
    for name in names {
        let root = name.split('.').next().unwrap_or(&name);
        let shadowed = sets.shadowed_names.contains(root);
        invalidate_utf8(sets, &name);
        if !shadowed {
            sets.reassigned_outer.insert(name);
        }
    }
}

pub(in crate::audit) fn peel_pat_ref_type(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Reference(pr) => pat = &pr.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            _ => return pat,
        }
    }
}

pub(super) fn peel_type_ref(mut ty: &syn::Type) -> &syn::Type {
    loop {
        match ty {
            syn::Type::Reference(tr) => ty = &tr.elem,
            syn::Type::Paren(tp) => ty = &tp.elem,
            syn::Type::Group(tg) => ty = &tg.elem,
            _ => return ty,
        }
    }
}

pub(super) fn collect_local_targets<'a>(
    mut pat: &'a Pat,
    mut ty: Option<&'a syn::Type>,
    idents: &mut Vec<(String, bool)>,
    tuples: &mut Vec<(&'a syn::PatTuple, Option<&'a syn::TypeTuple>)>,
) {
    loop {
        match pat {
            Pat::Reference(pr) => pat = &pr.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Type(pt) => {
                ty = Some(peel_type_ref(&pt.ty));
                pat = &pt.pat;
            }
            _ => break,
        }
    }
    match pat {
        Pat::Ident(pi) => {
            idents.push((pi.ident.to_string(), ty.is_some_and(is_string_type)));
            if let Some((_, sub)) = &pi.subpat {
                collect_local_targets(sub, ty, idents, tuples);
            }
        }
        Pat::Tuple(pt) => {
            let tt = ty.and_then(|t| match t {
                syn::Type::Tuple(tup) => Some(tup),
                _ => None,
            });
            tuples.push((pt, tt));
        }
        _ => {}
    }
}
