use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use cargo_metadata::Metadata;
use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::{
    Attribute, Block, Expr, GenericArgument, GenericParam, Generics, Item, Meta, Pat,
    PathArguments, Stmt, Token, Type, TypeParamBound, UnOp, UseTree, WherePredicate,
};

use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::policy::BoundariesPolicy;
use crate::workspace::WorkspacePaths;

use super::super::mod_index::{ModKey, ResolvedTarget, WorkspaceModIndex};

pub(super) type TypeKey = (ModKey, String);

pub(in crate::audit) struct WorkspaceAuditInput<'a> {
    pub(in crate::audit) paths: &'a WorkspacePaths,
    pub(in crate::audit) metadata: &'a Metadata,
    pub(in crate::audit) graph: &'a WorkspaceGraph,
    pub(in crate::audit) mod_idx: &'a WorkspaceModIndex<'a>,
    pub(in crate::audit) policy: &'a BoundariesPolicy,
    pub(in crate::audit) scope_files: Option<&'a BTreeSet<String>>,
}

#[derive(Clone, Default)]
pub(super) struct AliasSnapshot(Rc<AliasSnapshotInner>);

#[derive(Default)]
struct AliasSnapshotInner {
    bindings: BTreeMap<String, Vec<String>>,
    globs: Vec<Vec<String>>,
}

#[derive(Default)]
pub(super) struct CfgModIndex {
    files: BTreeSet<ModKey>,
    inlines: BTreeSet<ModKey>,
    cfg_gated: BTreeSet<ModKey>,
}

impl CfgModIndex {
    pub(super) fn visit_file(
        &mut self,
        rel_path: &str,
        ast: &syn::File,
        mod_idx: &WorkspaceModIndex<'_>,
    ) {
        if attrs_have_cfg_test(&ast.attrs) {
            return;
        }
        let base_mod = file_mod_key(mod_idx, rel_path);
        self.files.insert(base_mod.clone());
        let under_cfg = has_any_cfg_attr(&ast.attrs);
        if under_cfg {
            self.cfg_gated.insert(base_mod.clone());
        }
        self.visit_items(&base_mod.0, &base_mod.1, &ast.items, under_cfg);
    }

    pub(super) fn is_mod_cfg_gated(&self, mod_key: &ModKey) -> bool {
        if self.cfg_gated.contains(mod_key) {
            return true;
        }
        let mut cur = mod_key.1.as_str();
        while let Some((parent, _)) = cur.rsplit_once("::") {
            if self
                .cfg_gated
                .contains(&(mod_key.0.clone(), parent.to_owned()))
            {
                return true;
            }
            cur = parent;
        }
        false
    }

    fn has_file_mod(&self, mod_key: &ModKey) -> bool {
        self.files.contains(mod_key)
    }

    fn has_inline_mod(&self, mod_key: &ModKey) -> bool {
        self.inlines.contains(mod_key)
    }

    fn visit_items(&mut self, pkg: &str, cur_mod: &str, items: &[Item], under_cfg: bool) {
        for item in items {
            let Item::Mod(m) = item else { continue };
            if attrs_have_cfg_test(&m.attrs) {
                continue;
            }
            let next_mod = child_mod(cur_mod, &m.ident.to_string());
            let mod_key = (pkg.to_owned(), next_mod.clone());
            let next_cfg = under_cfg || has_any_cfg_attr(&m.attrs);
            if next_cfg {
                self.cfg_gated.insert(mod_key.clone());
            }
            if let Some((_, inner)) = &m.content {
                self.inlines.insert(mod_key);
                self.visit_items(pkg, &next_mod, inner, next_cfg);
            }
        }
    }
}

struct AliasUndo {
    pushed_keys: Vec<String>,
    pushed_globs: usize,
}

#[derive(Default)]
pub(super) struct ScopedAliases {
    bindings: BTreeMap<String, Vec<Vec<String>>>,
    globs: Vec<Vec<String>>,
    cached: AliasSnapshot,
    undo_stack: Vec<AliasUndo>,
}

impl ScopedAliases {
    pub(super) fn push_item_uses(&mut self, items: &[Item]) {
        let mut undo = AliasUndo {
            pushed_keys: Vec::new(),
            pushed_globs: 0,
        };
        for item in items {
            if let Item::Use(u) = item
                && !attrs_have_cfg_test(&u.attrs)
                && !has_any_cfg_attr(&u.attrs)
            {
                self.record_use_tree(&u.tree, &[], &mut undo);
            }
        }
        if !undo.pushed_keys.is_empty() || undo.pushed_globs > 0 {
            self.rebuild_snapshot();
        }
        self.undo_stack.push(undo);
    }

    pub(super) fn push_block_uses(&mut self, block: &Block) {
        let mut undo = AliasUndo {
            pushed_keys: Vec::new(),
            pushed_globs: 0,
        };
        for stmt in &block.stmts {
            if let Stmt::Item(Item::Use(u)) = stmt
                && !attrs_have_cfg_test(&u.attrs)
                && !has_any_cfg_attr(&u.attrs)
            {
                self.record_use_tree(&u.tree, &[], &mut undo);
            }
        }
        if !undo.pushed_keys.is_empty() || undo.pushed_globs > 0 {
            self.rebuild_snapshot();
        }
        self.undo_stack.push(undo);
    }

    pub(super) fn pop(&mut self) {
        let Some(undo) = self.undo_stack.pop() else {
            return;
        };
        let changed = !undo.pushed_keys.is_empty() || undo.pushed_globs > 0;
        for key in undo.pushed_keys {
            if let Some(stack) = self.bindings.get_mut(&key) {
                drop(stack.pop());
                if stack.is_empty() {
                    self.bindings.remove(&key);
                }
            }
        }
        for _ in 0..undo.pushed_globs {
            drop(self.globs.pop());
        }
        if changed {
            self.rebuild_snapshot();
        }
    }

    pub(super) fn snapshot(&self) -> AliasSnapshot {
        self.cached.clone()
    }

    fn rebuild_snapshot(&mut self) {
        let bindings = self
            .bindings
            .iter()
            .filter_map(|(k, stack)| stack.last().map(|v| (k.clone(), v.clone())))
            .collect();
        self.cached = AliasSnapshot(Rc::new(AliasSnapshotInner {
            bindings,
            globs: self.globs.clone(),
        }));
    }

    fn record_use_tree(&mut self, tree: &UseTree, prefix: &[String], undo: &mut AliasUndo) {
        match tree {
            UseTree::Path(p) => {
                let mut next = prefix.to_vec();
                next.push(p.ident.to_string());
                self.record_use_tree(&p.tree, &next, undo);
            }
            UseTree::Name(n) => {
                if n.ident == "self" {
                    if let Some(last) = prefix.last() {
                        self.push_binding(last.clone(), prefix.to_vec(), undo);
                    }
                    return;
                }
                let mut full = prefix.to_vec();
                full.push(n.ident.to_string());
                self.push_binding(n.ident.to_string(), full, undo);
            }
            UseTree::Rename(r) => {
                let full = if r.ident == "self" {
                    if prefix.is_empty() {
                        return;
                    }
                    prefix.to_vec()
                } else {
                    let mut out = prefix.to_vec();
                    out.push(r.ident.to_string());
                    out
                };
                self.push_binding(r.rename.to_string(), full, undo);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.record_use_tree(item, prefix, undo);
                }
            }
            UseTree::Glob(_) => {
                if !prefix.is_empty() {
                    self.globs.push(prefix.to_vec());
                    undo.pushed_globs += 1;
                }
            }
        }
    }

    fn push_binding(&mut self, key: String, full: Vec<String>, undo: &mut AliasUndo) {
        self.bindings.entry(key.clone()).or_default().push(full);
        undo.pushed_keys.push(key);
    }
}

impl AliasSnapshot {
    pub(super) fn expand_path(&self, segs: &[String]) -> Vec<String> {
        let Some(first) = segs.first() else {
            return Vec::new();
        };
        if let Some(target) = self.0.bindings.get(first) {
            let mut out = target.clone();
            out.extend(segs.get(1..).unwrap_or(&[]).iter().cloned());
            return out;
        }
        segs.to_vec()
    }

    pub(super) fn globs_slice(&self) -> &[Vec<String>] {
        &self.0.globs
    }
}

pub(super) fn resolve_type_key(
    mod_idx: &WorkspaceModIndex<'_>,
    cfg_mods: &CfgModIndex,
    rel_path: &str,
    eff_mod: &ModKey,
    expanded_segs: &[String],
) -> Option<TypeKey> {
    if expanded_segs.is_empty() {
        return None;
    }
    let rewritten = rewrite_relative_for_inline(eff_mod, expanded_segs);
    let target = if let Some(first) = rewritten.first()
        && matches!(first.as_str(), "crate" | "self" | "super")
    {
        mod_idx.resolve_path(rel_path, &rewritten, false)?
    } else if rewritten.len() == 1 {
        let leaf = rewritten.first()?;
        return Some((eff_mod.clone(), leaf.clone()));
    } else {
        let candidate_inline = if let Some(prefix) = rewritten.get(..rewritten.len() - 1) {
            let mut cur = eff_mod.1.clone();
            for seg in prefix {
                cur = child_mod(&cur, seg);
            }
            let key = (eff_mod.0.clone(), cur);
            cfg_mods
                .has_inline_mod(&key)
                .then(|| (key, rewritten.last().cloned()))
        } else {
            None
        };
        if let Some((mod_key, Some(item))) = candidate_inline {
            return Some((mod_key, item));
        }
        let first_child = rewritten
            .first()
            .map(|first| (eff_mod.0.clone(), child_mod(&eff_mod.1, first)));
        let as_child = || {
            let mut rel_self = vec!["self".to_owned()];
            rel_self.extend(rewritten.iter().cloned());
            rewrite_relative_for_inline(eff_mod, &rel_self)
        };
        if first_child
            .as_ref()
            .is_some_and(|k| cfg_mods.has_file_mod(k) || cfg_mods.has_inline_mod(k))
            && let Some(found) = mod_idx.resolve_path(rel_path, &as_child(), false)
        {
            found
        } else if let Some(found) = mod_idx.resolve_path(rel_path, &rewritten, false) {
            found
        } else {
            mod_idx.resolve_path(rel_path, &as_child(), false)?
        }
    };
    normalize_resolved_type(target, cfg_mods)
}

fn rewrite_relative_for_inline(eff_mod: &ModKey, segs: &[String]) -> Vec<String> {
    let Some(first) = segs.first() else {
        return Vec::new();
    };
    if first == "self" {
        let mut out = vec!["crate".to_owned()];
        if eff_mod.1 != "lib" && eff_mod.1 != "main" {
            out.extend(eff_mod.1.split("::").map(str::to_owned));
        }
        out.extend(segs.get(1..).unwrap_or(&[]).iter().cloned());
        return out;
    }
    if first == "super" {
        let sup_count = segs.iter().take_while(|s| s.as_str() == "super").count();
        let mut parts: Vec<&str> = if eff_mod.1 == "lib" || eff_mod.1 == "main" {
            Vec::new()
        } else {
            eff_mod.1.split("::").collect()
        };
        for _ in 0..sup_count {
            let _ = parts.pop();
        }
        let mut out = vec!["crate".to_owned()];
        out.extend(parts.into_iter().map(str::to_owned));
        out.extend(segs.get(sup_count..).unwrap_or(&[]).iter().cloned());
        return out;
    }
    segs.to_vec()
}

fn normalize_resolved_type(target: ResolvedTarget, cfg_mods: &CfgModIndex) -> Option<TypeKey> {
    match target {
        ResolvedTarget::Item { mod_key, item } => Some((mod_key, item)),
        ResolvedTarget::Assoc {
            mod_key,
            owner,
            item,
        } => {
            let nested = (mod_key.0, child_mod(&mod_key.1, &owner));
            cfg_mods.has_inline_mod(&nested).then_some((nested, item))
        }
        ResolvedTarget::Module => None,
    }
}

pub(super) fn file_mod_key(mod_idx: &WorkspaceModIndex<'_>, rel_path: &str) -> ModKey {
    if let Some(mk) = mod_idx.file_mod.get(rel_path) {
        return mk.clone();
    }
    let crate_key = rel_path
        .split_once("/src/")
        .map_or_else(String::new, |(p, _)| p.to_owned());
    let tail = rel_path.split_once("/src/").map_or_else(
        || rel_path.strip_prefix("src/").unwrap_or(rel_path),
        |(_, t)| t,
    );
    let trimmed = tail.strip_suffix(".rs").unwrap_or(tail);
    let mod_path = trimmed
        .strip_suffix("/mod")
        .unwrap_or(trimmed)
        .replace('/', "::");
    (crate_key, mod_path)
}

pub(super) fn effective_mod_key(base: &ModKey, inline_mods: &[String]) -> ModKey {
    let mut cur = base.1.clone();
    for seg in inline_mods {
        cur = child_mod(&cur, seg);
    }
    (base.0.clone(), cur)
}

fn child_mod(parent: &str, child: &str) -> String {
    if parent == "lib" || parent == "main" || parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}::{child}")
    }
}

pub(super) fn has_any_cfg_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("cfg"))
}

pub(super) fn is_test_fn(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_test_fn_attr)
}

pub(super) fn is_ignored_pat(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => pi.ident.to_string().starts_with('_'),
        Pat::Reference(r) => is_ignored_pat(&r.pat),
        Pat::Paren(p) => is_ignored_pat(&p.pat),
        _ => false,
    }
}

const OWNED_WRAPPERS: [&str; 11] = [
    "Option", "Result", "Vec", "Box", "Arc", "Rc", "Cow", "Pin", "HashMap", "BTreeMap", "VecDeque",
];
const MAX_CFG_ATTR_DEPTH: usize = 4;

pub(super) fn has_repr_transparent(attrs: &[Attribute]) -> bool {
    any_attr_or_cfg_attr(attrs, |m| meta_has_repr(m, &["transparent"]))
}

pub(super) fn has_repr_c_or_dto_derive(attrs: &[Attribute], derives: &[&str]) -> bool {
    any_attr_or_cfg_attr(attrs, |m| {
        meta_has_repr(m, &["C"]) || meta_has_derive(m, derives, false)
    })
}

pub(super) fn has_schema_derive_or_doc_hidden(attrs: &[Attribute], derives: &[&str]) -> bool {
    attrs.iter().any(|a| {
        let p = a.path();
        p.is_ident("cfg") || p.is_ident("wasm_bindgen")
    }) || any_attr_or_cfg_attr(attrs, |m| meta_exempts_struct(m, derives))
}

pub(super) fn has_schema_field_attr(named: &syn::FieldsNamed) -> bool {
    named
        .named
        .iter()
        .any(|f| any_attr_or_cfg_attr(&f.attrs, |m| is_schema_path(m.path())))
}

fn any_attr_or_cfg_attr(attrs: &[Attribute], pred: impl Fn(&Meta) -> bool) -> bool {
    attrs.iter().any(|a| {
        if a.path().is_ident("cfg_attr") {
            cfg_attr_inner_metas(a).iter().any(&pred)
        } else {
            pred(&a.meta)
        }
    })
}

fn meta_exempts_struct(meta: &Meta, derives: &[&str]) -> bool {
    meta_has_doc_hidden(meta)
        || meta_has_repr(meta, &["C", "transparent"])
        || meta_has_derive(meta, derives, true)
}

fn consume_nested_meta_rest(nm: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<()> {
    if nm.input.peek(Token![=]) {
        let _v: Expr = nm.value()?.parse()?;
    } else if nm.input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in nm.input);
        drop(content.parse::<TokenStream>()?);
    }
    Ok(())
}

fn meta_has_flag(meta: &Meta, outer: &str, flags: &[&str]) -> bool {
    let Meta::List(list) = meta else { return false };
    if !list.path.is_ident(outer) {
        return false;
    }
    let mut matched = false;
    let _res = list.parse_nested_meta(|nm| {
        if flags.iter().any(|n| nm.path.is_ident(n))
            && !nm.input.peek(Token![=])
            && !nm.input.peek(syn::token::Paren)
        {
            matched = true;
        } else {
            consume_nested_meta_rest(&nm)?;
        }
        Ok(())
    });
    matched
}

fn meta_has_doc_hidden(meta: &Meta) -> bool {
    meta_has_flag(meta, "doc", &["hidden"])
}

fn meta_has_repr(meta: &Meta, names: &[&str]) -> bool {
    meta_has_flag(meta, "repr", names)
}

fn meta_has_derive(meta: &Meta, derives: &[&str], include_prost: bool) -> bool {
    let Meta::List(list) = meta else { return false };
    if !list.path.is_ident("derive") {
        return false;
    }
    let mut matched = false;
    let _res = list.parse_nested_meta(|nm| {
        let segs = path_segments(&nm.path);
        let is_exact = segs.last().is_some_and(|s| derives.contains(&s.as_str()));
        let is_prost = include_prost
            && segs.len() >= 2
            && segs.get(segs.len() - 2).is_some_and(|s| s == "prost")
            && segs.last().is_some_and(|s| s == "Message");
        matched |= is_exact || is_prost;
        Ok(())
    });
    matched
}

fn is_schema_path(p: &syn::Path) -> bool {
    p.is_ident("prost") || p.is_ident("serde") || p.is_ident("arg") || p.is_ident("command")
}

fn cfg_attr_inner_metas(attr: &Attribute) -> Vec<Meta> {
    let mut out = Vec::new();
    collect_cfg_attr_metas(&attr.meta, 0, &mut out);
    out
}

fn collect_cfg_attr_metas(meta: &Meta, depth: usize, out: &mut Vec<Meta>) {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return;
    }
    let Meta::List(list) = meta else { return };
    let Ok(items) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return;
    };
    for inner in items.into_iter().skip(1) {
        if inner.path().is_ident("cfg_attr") {
            collect_cfg_attr_metas(&inner, depth + 1, out);
        } else {
            out.push(inner);
        }
    }
}

pub(super) fn collect_type_paths(ty: &Type, out: &mut Vec<Vec<String>>) {
    match ty {
        Type::Path(tp) if tp.qself.is_none() => {
            out.push(path_segments(&tp.path));
            if let Some(last) = tp.path.segments.last()
                && let PathArguments::AngleBracketed(ab) = &last.arguments
            {
                for arg in &ab.args {
                    if let GenericArgument::Type(inner) = arg {
                        collect_type_paths(inner, out);
                    }
                }
            }
        }
        Type::Reference(r) => collect_type_paths(&r.elem, out),
        Type::Tuple(t) => t.elems.iter().for_each(|e| collect_type_paths(e, out)),
        Type::Paren(p) => collect_type_paths(&p.elem, out),
        Type::Group(g) => collect_type_paths(&g.elem, out),
        Type::Slice(s) => collect_type_paths(&s.elem, out),
        Type::Array(a) => collect_type_paths(&a.elem, out),
        _ => {}
    }
}

pub(super) fn collect_owned_return_paths(ty: &Type, inside_ref: bool, out: &mut Vec<Vec<String>>) {
    match ty {
        Type::Reference(r) => collect_owned_return_paths(&r.elem, true, out),
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return;
            };
            if OWNED_WRAPPERS.contains(&last.ident.to_string().as_str()) {
                if let PathArguments::AngleBracketed(ab) = &last.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            collect_owned_return_paths(inner, inside_ref, out);
                        }
                    }
                }
            } else if !inside_ref {
                out.push(path_segments(&tp.path));
            }
        }
        Type::Tuple(t) => t
            .elems
            .iter()
            .for_each(|e| collect_owned_return_paths(e, inside_ref, out)),
        Type::Paren(p) => collect_owned_return_paths(&p.elem, inside_ref, out),
        Type::Group(g) => collect_owned_return_paths(&g.elem, inside_ref, out),
        _ => {}
    }
}

pub(super) fn collect_callback_arg_paths(ty: &Type, out: &mut Vec<Vec<String>>) {
    match ty {
        Type::Reference(r) => collect_callback_arg_paths(&r.elem, out),
        Type::Paren(p) => collect_callback_arg_paths(&p.elem, out),
        Type::Group(g) => collect_callback_arg_paths(&g.elem, out),
        Type::Tuple(t) => t
            .elems
            .iter()
            .for_each(|e| collect_callback_arg_paths(e, out)),
        Type::Slice(s) => collect_callback_arg_paths(&s.elem, out),
        Type::Array(a) => collect_callback_arg_paths(&a.elem, out),
        Type::ImplTrait(it) => collect_bounds_callback_args(&it.bounds, out),
        Type::TraitObject(to) => collect_bounds_callback_args(&to.bounds, out),
        Type::BareFn(bf) => {
            for arg in &bf.inputs {
                collect_type_paths(&arg.ty, out);
            }
        }
        Type::Path(tp) if tp.qself.is_none() => {
            if let Some(last) = tp.path.segments.last() {
                match &last.arguments {
                    PathArguments::AngleBracketed(ab) => {
                        for arg in &ab.args {
                            if let GenericArgument::Type(inner) = arg {
                                collect_callback_arg_paths(inner, out);
                            }
                        }
                    }
                    PathArguments::Parenthesized(par)
                        if matches!(last.ident.to_string().as_str(), "Fn" | "FnMut" | "FnOnce") =>
                    {
                        for arg in &par.inputs {
                            collect_type_paths(arg, out);
                        }
                    }
                    PathArguments::Parenthesized(_) | PathArguments::None => {}
                }
            }
        }
        _ => {}
    }
}

pub(super) fn collect_generics_callback_arg_paths(generics: &Generics, out: &mut Vec<Vec<String>>) {
    for param in &generics.params {
        if let GenericParam::Type(tp) = param {
            collect_bounds_callback_args(&tp.bounds, out);
        }
    }
    if let Some(wc) = &generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(wp) = pred {
                collect_bounds_callback_args(&wp.bounds, out);
            }
        }
    }
}

fn collect_bounds_callback_args(
    bounds: &Punctuated<TypeParamBound, Token![+]>,
    out: &mut Vec<Vec<String>>,
) {
    for b in bounds {
        let TypeParamBound::Trait(tb) = b else {
            continue;
        };
        let Some(last) = tb.path.segments.last() else {
            continue;
        };
        match &last.arguments {
            PathArguments::Parenthesized(par)
                if matches!(last.ident.to_string().as_str(), "Fn" | "FnMut" | "FnOnce") =>
            {
                par.inputs.iter().for_each(|a| collect_type_paths(a, out));
            }
            PathArguments::AngleBracketed(ab) => {
                for arg in &ab.args {
                    if let GenericArgument::Type(inner) = arg {
                        collect_callback_arg_paths(inner, out);
                    }
                }
            }
            PathArguments::Parenthesized(_) | PathArguments::None => {}
        }
    }
}

pub(super) fn substitute_self_segs(segs: &[String], owner: Option<&[String]>) -> Vec<String> {
    if segs.first().is_some_and(|s| s == "Self")
        && let Some(ow) = owner
    {
        let mut out = ow.to_vec();
        out.extend(segs.get(1..).unwrap_or(&[]).iter().cloned());
        return out;
    }
    segs.to_vec()
}

pub(super) fn collect_macro_dot_fields(
    tokens: TokenStream,
    out: &mut Vec<(Option<String>, String)>,
) {
    let items: Vec<TokenTree> = tokens.into_iter().collect();
    for (idx, tt) in items.iter().enumerate() {
        if let TokenTree::Group(g) = tt {
            collect_macro_dot_fields(g.stream(), out);
            continue;
        }
        let is_dot = matches!(tt, TokenTree::Punct(p) if p.as_char() == '.' && p.spacing() == Spacing::Alone);
        let prev_is_dot = idx > 0
            && matches!(items.get(idx - 1), Some(TokenTree::Punct(p)) if p.as_char() == '.');
        if !is_dot || prev_is_dot {
            continue;
        }
        let Some(TokenTree::Ident(id)) = items.get(idx + 1) else {
            continue;
        };
        let next = items.get(idx + 2);
        let is_method_or_path = matches!(next, Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
            || matches!(next, Some(TokenTree::Punct(p)) if p.as_char() == ':');
        if is_method_or_path {
            continue;
        }
        let base = if idx > 0
            && let Some(TokenTree::Ident(b)) = items.get(idx - 1)
        {
            Some(b.to_string())
        } else {
            None
        };
        out.push((base, id.to_string()));
    }
}

pub(super) fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

pub(super) fn type_leaf_ident(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(String::new, |s| s.ident.to_string()),
        Type::Reference(r) => type_leaf_ident(&r.elem),
        Type::Paren(p) => type_leaf_ident(&p.elem),
        Type::Group(g) => type_leaf_ident(&g.elem),
        _ => String::new(),
    }
}

pub(super) fn type_path_segments(ty: &Type) -> Option<Vec<String>> {
    match ty {
        Type::Path(tp) if tp.qself.is_none() => Some(path_segments(&tp.path)),
        Type::Reference(r) => type_path_segments(&r.elem),
        Type::Paren(p) => type_path_segments(&p.elem),
        Type::Group(g) => type_path_segments(&g.elem),
        _ => None,
    }
}

pub(super) fn peel_expr_root_ident(mut expr: &Expr) -> Option<String> {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            Expr::Path(ep) => return ep.path.get_ident().map(ToString::to_string),
            _ => return None,
        }
    }
}

pub(super) fn is_exhaustive_hash_or_eq_fn(name: &str) -> bool {
    name.contains("hash")
        || name.contains("fingerprint")
        || name.contains("damage")
        || name == "eq"
        || name.starts_with("eq_")
        || name.ends_with("_eq")
        || name.contains("_eq_")
}
