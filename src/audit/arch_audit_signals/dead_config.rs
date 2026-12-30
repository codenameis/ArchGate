use std::collections::{BTreeMap, BTreeSet, VecDeque};

use syn::visit::{self, Visit};
use syn::{
    Expr, Fields, FnArg, GenericArgument, ImplItem, Item, Member, Pat, PathArguments, ReturnType,
    Signature, Type, Visibility,
};

use crate::graph::rules::attrs_have_cfg_test;

use super::super::match_cqs_signals::push_sig;
use super::super::mod_index::{ModKey, WorkspaceModIndex};
use super::super::signals::SignalFinding;
use super::ast_scope::{
    AliasSnapshot, CfgModIndex, ScopedAliases, TypeKey, collect_callback_arg_paths,
    collect_generics_callback_arg_paths, collect_macro_dot_fields, collect_owned_return_paths,
    collect_type_paths, effective_mod_key, file_mod_key, has_any_cfg_attr,
    has_schema_derive_or_doc_hidden, has_schema_field_attr, is_ignored_pat, is_test_fn,
    path_segments, resolve_type_key, substitute_self_segs, type_path_segments,
};

const MIN_PUB_FIELDS: usize = 3;
const MIN_CRATE_READ_FIELDS: usize = 2;
const EXEMPT_DERIVES: [&str; 5] = ["Serialize", "Deserialize", "Parser", "Args", "Subcommand"];

#[derive(Default)]
pub(super) struct DeadConfigCollector {
    candidates: Vec<PubStructCandidate>,
    raw_field_types: Vec<(TypeKey, String, ScopedPath)>,
    raw_pub_edges: Vec<(TypeKey, ScopedPath)>,
    raw_param_types: Vec<RawTypeRef>,
    raw_return_types: Vec<RawTypeRef>,
    raw_typed_reads: Vec<RawTypedRead>,
    untyped_ws_reads: BTreeSet<String>,
}

struct PubStructCandidate {
    type_key: TypeKey,
    file: String,
    pub_fields: Vec<(String, usize)>,
    in_scope: bool,
}

struct ScopedPath {
    rel_path: String,
    eff_mod: ModKey,
    target_segs: Vec<String>,
    aliases: AliasSnapshot,
}

impl ScopedPath {
    fn resolve_segs(
        &self,
        segs: &[String],
        mod_idx: &WorkspaceModIndex<'_>,
        cfg_mods: &CfgModIndex,
    ) -> Option<TypeKey> {
        resolve_type_key(
            mod_idx,
            cfg_mods,
            &self.rel_path,
            &self.eff_mod,
            &self.aliases.expand_path(segs),
        )
    }
}

struct RawTypeRef {
    owner_segs: Option<Vec<String>>,
    path: ScopedPath,
}

#[derive(Clone)]
enum RawTypeHint {
    Path(Vec<String>),
    Field(Box<RawTypeHint>, String),
    Elem(Vec<String>),
}

struct RawTypedRead {
    recv_hint: RawTypeHint,
    field_name: String,
    rel_path: String,
    eff_mod: ModKey,
    owner_segs: Option<Vec<String>>,
    aliases: AliasSnapshot,
}

struct DeclCtx<'a> {
    rel_path: &'a str,
    base_mod: &'a ModKey,
    eff_mod: ModKey,
    snap: AliasSnapshot,
    in_scope: bool,
    under_cfg: bool,
    inline_mods: Vec<String>,
    aliases: ScopedAliases,
}

impl DeclCtx<'_> {
    fn scoped(&self, target_segs: Vec<String>) -> ScopedPath {
        ScopedPath {
            rel_path: self.rel_path.to_owned(),
            eff_mod: self.eff_mod.clone(),
            target_segs,
            aliases: self.snap.clone(),
        }
    }
}

impl DeadConfigCollector {
    pub(super) fn visit_file(
        &mut self,
        rel_path: &str,
        ast: &syn::File,
        in_scope: bool,
        mod_idx: &WorkspaceModIndex<'_>,
    ) {
        if attrs_have_cfg_test(&ast.attrs) {
            return;
        }
        let base_mod = file_mod_key(mod_idx, rel_path);
        let mut aliases = ScopedAliases::default();
        aliases.push_item_uses(&ast.items);
        let mut dctx = DeclCtx {
            rel_path,
            base_mod: &base_mod,
            eff_mod: base_mod.clone(),
            snap: aliases.snapshot(),
            in_scope,
            under_cfg: has_any_cfg_attr(&ast.attrs),
            inline_mods: Vec::new(),
            aliases,
        };
        collect_decl_items(self, &ast.items, &mut dctx);
        dctx.aliases.pop();

        let mut reader = FieldReadVisitor {
            rel_path,
            base_mod: &base_mod,
            inline_mods: Vec::new(),
            aliases: ScopedAliases::default(),
            current_owner: None,
            local_types: BTreeMap::new(),
            typed_reads: &mut self.raw_typed_reads,
            untyped_reads: &mut self.untyped_ws_reads,
        };
        reader.aliases.push_item_uses(&ast.items);
        reader.visit_file(ast);
        reader.aliases.pop();
    }

    pub(super) fn finish(
        self,
        mod_idx: &WorkspaceModIndex<'_>,
        cfg_mods: &CfgModIndex,
        scope_files: Option<&BTreeSet<String>>,
        findings: &mut Vec<SignalFinding>,
    ) {
        let mut field_types: BTreeMap<(TypeKey, String), TypeKey> = BTreeMap::new();
        for (owner, field, path) in &self.raw_field_types {
            if let Some(tk) = path.resolve_segs(&path.target_segs, mod_idx, cfg_mods) {
                field_types.insert((owner.clone(), field.clone()), tk);
            }
        }
        let param_consumed = resolve_type_refs(&self.raw_param_types, mod_idx, cfg_mods);
        let externally_delivered = compute_externally_delivered(
            &self.raw_return_types,
            &self.raw_pub_edges,
            mod_idx,
            cfg_mods,
        );

        let mut typed_reads: BTreeMap<TypeKey, BTreeSet<String>> = BTreeMap::new();
        let mut untyped_reads = self.untyped_ws_reads;
        for rd in &self.raw_typed_reads {
            if let Some(owner) =
                resolve_type_hint(rd, &rd.recv_hint, mod_idx, cfg_mods, &field_types)
            {
                typed_reads
                    .entry(owner)
                    .or_default()
                    .insert(rd.field_name.clone());
            } else {
                untyped_reads.insert(rd.field_name.clone());
            }
        }

        for cand in &self.candidates {
            if !cand.in_scope
                || scope_files.is_some_and(|s| !s.contains(&cand.file))
                || cfg_mods.is_mod_cfg_gated(&cand.type_key.0)
                || !param_consumed.contains(&cand.type_key)
                || externally_delivered.contains(&cand.type_key)
            {
                continue;
            }
            let read_set = typed_reads.get(&cand.type_key);
            let read_count = cand
                .pub_fields
                .iter()
                .filter(|(f, _)| read_set.is_some_and(|s| s.contains(f)))
                .count();
            let total_pub = cand.pub_fields.len();
            if read_count < MIN_CRATE_READ_FIELDS || read_count * 2 < total_pub {
                continue;
            }
            let struct_name = &cand.type_key.1;
            for (field_name, line) in &cand.pub_fields {
                if read_set.is_some_and(|s| s.contains(field_name))
                    || untyped_reads.contains(field_name)
                {
                    continue;
                }
                push_sig(
                    findings,
                    "SIG-DEAD-CONFIG-FIELD-001",
                    &cand.file,
                    *line,
                    format!("{struct_name}.{field_name}"),
                    format!(
                        "public field `{struct_name}.{field_name}` has 0 production reads across the workspace while `{struct_name}` is consumed ({read_count}/{total_pub} pub fields read); wire it up or remove the dead field"
                    ),
                );
            }
        }
    }
}

fn collect_decl_items(collector: &mut DeadConfigCollector, items: &[Item], ctx: &mut DeclCtx<'_>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let prev_cfg = ctx.under_cfg;
                    ctx.under_cfg = prev_cfg || has_any_cfg_attr(&m.attrs);
                    ctx.inline_mods.push(m.ident.to_string());
                    let prev_eff = std::mem::replace(
                        &mut ctx.eff_mod,
                        effective_mod_key(ctx.base_mod, &ctx.inline_mods),
                    );
                    let prev_aliases = std::mem::take(&mut ctx.aliases);
                    ctx.aliases.push_item_uses(inner);
                    let prev_snap = std::mem::replace(&mut ctx.snap, ctx.aliases.snapshot());
                    collect_decl_items(collector, inner, ctx);
                    ctx.snap = prev_snap;
                    ctx.aliases = prev_aliases;
                    ctx.eff_mod = prev_eff;
                    drop(ctx.inline_mods.pop());
                    ctx.under_cfg = prev_cfg;
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                record_struct_decl(collector, s, ctx);
            }
            Item::Enum(e)
                if !ctx.under_cfg
                    && !attrs_have_cfg_test(&e.attrs)
                    && !has_any_cfg_attr(&e.attrs)
                    && matches!(e.vis, Visibility::Public(_)) =>
            {
                let key = (ctx.eff_mod.clone(), e.ident.to_string());
                for v in e.variants.iter().filter(|v| !has_any_cfg_attr(&v.attrs)) {
                    for f in v.fields.iter().filter(|f| !has_any_cfg_attr(&f.attrs)) {
                        let mut paths = Vec::new();
                        collect_type_paths(&f.ty, &mut paths);
                        collector
                            .raw_pub_edges
                            .extend(paths.into_iter().map(|s| (key.clone(), ctx.scoped(s))));
                    }
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) && !is_test_fn(&f.attrs) => {
                record_sig_types(
                    collector,
                    None,
                    matches!(f.vis, Visibility::Public(_)),
                    &f.sig,
                    ctx,
                );
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                record_impl_sigs(collector, imp, ctx);
            }
            _ => {}
        }
    }
}

fn push_type_refs(
    out: &mut Vec<RawTypeRef>,
    paths: Vec<Vec<String>>,
    owner: Option<&[String]>,
    ctx: &DeclCtx<'_>,
) {
    out.extend(paths.into_iter().map(|s| RawTypeRef {
        owner_segs: owner.map(<[String]>::to_vec),
        path: ctx.scoped(s),
    }));
}

fn record_struct_decl(c: &mut DeadConfigCollector, s: &syn::ItemStruct, ctx: &DeclCtx<'_>) {
    let key = (ctx.eff_mod.clone(), s.ident.to_string());
    if let Fields::Named(named) = &s.fields {
        for f in &named.named {
            if let Some(id) = &f.ident
                && let Some(target_segs) = type_path_segments(&f.ty)
            {
                c.raw_field_types
                    .push((key.clone(), id.to_string(), ctx.scoped(target_segs)));
            }
        }
    }
    if ctx.under_cfg || !matches!(s.vis, Visibility::Public(_)) {
        return;
    }
    let is_pub_f =
        |f: &&syn::Field| matches!(f.vis, Visibility::Public(_)) && !has_any_cfg_attr(&f.attrs);
    for f in s.fields.iter().filter(is_pub_f) {
        let mut paths = Vec::new();
        collect_type_paths(&f.ty, &mut paths);
        c.raw_pub_edges
            .extend(paths.into_iter().map(|s| (key.clone(), ctx.scoped(s))));
        let mut cb = Vec::new();
        collect_callback_arg_paths(&f.ty, &mut cb);
        push_type_refs(&mut c.raw_return_types, cb, None, ctx);
    }
    let Fields::Named(named) = &s.fields else {
        return;
    };
    if has_schema_derive_or_doc_hidden(&s.attrs, &EXEMPT_DERIVES) || has_schema_field_attr(named) {
        return;
    }
    let pub_fields: Vec<_> = named
        .named
        .iter()
        .filter(is_pub_f)
        .filter_map(|f| {
            let id = f.ident.as_ref()?;
            let n = id.to_string();
            (!n.starts_with('_')).then_some((n, id.span().start().line))
        })
        .collect();
    if pub_fields.len() >= MIN_PUB_FIELDS {
        c.candidates.push(PubStructCandidate {
            type_key: key,
            file: ctx.rel_path.to_owned(),
            pub_fields,
            in_scope: ctx.in_scope,
        });
    }
}

fn record_impl_sigs(collector: &mut DeadConfigCollector, imp: &syn::ItemImpl, ctx: &DeclCtx<'_>) {
    let owner_segs = type_path_segments(&imp.self_ty);
    if imp
        .trait_
        .as_ref()
        .and_then(|(_, p, _)| p.segments.last())
        .is_some_and(|s| s.ident == "Default" || s.ident == "From")
    {
        return;
    }
    for ii in &imp.items {
        let ImplItem::Fn(f) = ii else { continue };
        if attrs_have_cfg_test(&f.attrs) || is_test_fn(&f.attrs) {
            continue;
        }
        let is_pub = matches!(f.vis, Visibility::Public(_)) || imp.trait_.is_some();
        record_sig_types(collector, owner_segs.as_deref(), is_pub, &f.sig, ctx);
    }
}

fn record_sig_types(
    c: &mut DeadConfigCollector,
    owner: Option<&[String]>,
    is_pub: bool,
    sig: &Signature,
    ctx: &DeclCtx<'_>,
) {
    let mut cb = Vec::new();
    for arg in &sig.inputs {
        let FnArg::Typed(pt) = arg else { continue };
        let mut paths = Vec::new();
        collect_type_paths(&pt.ty, &mut paths);
        push_type_refs(&mut c.raw_param_types, paths, owner, ctx);
        if is_pub {
            collect_callback_arg_paths(&pt.ty, &mut cb);
        }
    }
    if is_pub {
        collect_generics_callback_arg_paths(&sig.generics, &mut cb);
        push_type_refs(&mut c.raw_return_types, cb, None, ctx);
        if let ReturnType::Type(_, ret_ty) = &sig.output {
            let mut ret_paths = Vec::new();
            collect_owned_return_paths(ret_ty, false, &mut ret_paths);
            push_type_refs(&mut c.raw_return_types, ret_paths, owner, ctx);
        }
    }
}

fn compute_externally_delivered(
    return_refs: &[RawTypeRef],
    raw_edges: &[(TypeKey, ScopedPath)],
    mod_idx: &WorkspaceModIndex<'_>,
    cfg_mods: &CfgModIndex,
) -> BTreeSet<TypeKey> {
    let mut pub_edges: BTreeMap<TypeKey, Vec<TypeKey>> = BTreeMap::new();
    for (from_key, path) in raw_edges {
        if let Some(to_key) = path.resolve_segs(&path.target_segs, mod_idx, cfg_mods) {
            pub_edges.entry(from_key.clone()).or_default().push(to_key);
        }
    }
    let mut delivered = resolve_type_refs(return_refs, mod_idx, cfg_mods);
    let mut queue: VecDeque<TypeKey> = delivered.iter().cloned().collect();
    while let Some(cur) = queue.pop_front() {
        for next in pub_edges.get(&cur).into_iter().flatten() {
            if delivered.insert(next.clone()) {
                queue.push_back(next.clone());
            }
        }
    }
    delivered
}

fn resolve_type_refs(
    refs: &[RawTypeRef],
    mod_idx: &WorkspaceModIndex<'_>,
    cfg_mods: &CfgModIndex,
) -> BTreeSet<TypeKey> {
    let mut out = BTreeSet::new();
    for r in refs {
        let sub = substitute_self_segs(&r.path.target_segs, r.owner_segs.as_deref());
        let Some(tk) = r.path.resolve_segs(&sub, mod_idx, cfg_mods) else {
            continue;
        };
        if r.owner_segs
            .as_deref()
            .is_some_and(|os| r.path.resolve_segs(os, mod_idx, cfg_mods).as_ref() == Some(&tk))
        {
            continue;
        }
        out.insert(tk);
    }
    out
}

fn resolve_type_hint(
    rd: &RawTypedRead,
    hint: &RawTypeHint,
    mod_idx: &WorkspaceModIndex<'_>,
    cfg_mods: &CfgModIndex,
    field_types: &BTreeMap<(TypeKey, String), TypeKey>,
) -> Option<TypeKey> {
    match hint {
        RawTypeHint::Path(segs) => {
            let sub = substitute_self_segs(segs, rd.owner_segs.as_deref());
            let exp = rd.aliases.expand_path(&sub);
            resolve_type_key(mod_idx, cfg_mods, &rd.rel_path, &rd.eff_mod, &exp)
        }
        RawTypeHint::Field(base, field) => {
            let owner = resolve_type_hint(rd, base, mod_idx, cfg_mods, field_types)?;
            field_types.get(&(owner, field.clone())).cloned()
        }
        RawTypeHint::Elem(_) => None,
    }
}

struct FieldReadVisitor<'a> {
    rel_path: &'a str,
    base_mod: &'a ModKey,
    inline_mods: Vec<String>,
    aliases: ScopedAliases,
    current_owner: Option<Vec<String>>,
    local_types: BTreeMap<String, RawTypeHint>,
    typed_reads: &'a mut Vec<RawTypedRead>,
    untyped_reads: &'a mut BTreeSet<String>,
}

impl FieldReadVisitor<'_> {
    fn hint_for_ident(&self, id: &str) -> Option<RawTypeHint> {
        if id == "self" {
            return self.current_owner.clone().map(RawTypeHint::Path);
        }
        self.local_types.get(id).cloned()
    }

    fn infer_expr_hint(&self, expr: &Expr) -> Option<RawTypeHint> {
        match expr {
            Expr::Paren(p) => self.infer_expr_hint(&p.expr),
            Expr::Group(g) => self.infer_expr_hint(&g.expr),
            Expr::Reference(r) => self.infer_expr_hint(&r.expr),
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => self.infer_expr_hint(&u.expr),
            Expr::Path(ep) => self.hint_for_ident(&ep.path.get_ident()?.to_string()),
            Expr::Field(ef) => {
                let Member::Named(m) = &ef.member else {
                    return None;
                };
                let base = self.infer_expr_hint(&ef.base)?;
                Some(RawTypeHint::Field(Box::new(base), m.to_string()))
            }
            Expr::Struct(es) => Some(RawTypeHint::Path(path_segments(&es.path))),
            Expr::Call(c) => {
                let Expr::Path(ep) = c.func.as_ref() else {
                    return None;
                };
                let segs = path_segments(&ep.path);
                let (last, prefix) = segs.split_last()?;
                (!prefix.is_empty() && matches!(last.as_str(), "new" | "default"))
                    .then(|| RawTypeHint::Path(prefix.to_vec()))
            }
            _ => None,
        }
    }

    fn infer_elem_hint(&self, expr: &Expr) -> Option<RawTypeHint> {
        match self.infer_expr_hint(expr) {
            Some(RawTypeHint::Elem(s)) => Some(RawTypeHint::Path(s)),
            _ => None,
        }
    }
}

fn bind_local_pat(lt: &mut BTreeMap<String, RawTypeHint>, pat: &Pat, hint: Option<RawTypeHint>) {
    match pat {
        Pat::Ident(pi) => {
            if let Some(h) = hint {
                lt.insert(pi.ident.to_string(), h);
            } else {
                lt.remove(&pi.ident.to_string());
            }
            if let Some((_, sub)) = &pi.subpat {
                bind_local_pat(lt, sub, None);
            }
        }
        Pat::Type(pt) => {
            let ann = type_path_segments(&pt.ty).map(RawTypeHint::Path).or(hint);
            bind_local_pat(lt, &pt.pat, ann);
        }
        Pat::Reference(r) => bind_local_pat(lt, &r.pat, hint),
        Pat::Paren(p) => bind_local_pat(lt, &p.pat, hint),
        Pat::Struct(ps) => ps
            .fields
            .iter()
            .for_each(|fp| bind_local_pat(lt, &fp.pat, None)),
        Pat::Tuple(t) => t.elems.iter().for_each(|el| bind_local_pat(lt, el, None)),
        Pat::TupleStruct(ts) => ts.elems.iter().for_each(|el| bind_local_pat(lt, el, None)),
        Pat::Slice(sl) => sl.elems.iter().for_each(|el| bind_local_pat(lt, el, None)),
        Pat::Or(po) => po.cases.iter().for_each(|c| bind_local_pat(lt, c, None)),
        _ => {}
    }
}

fn container_inner_segs(ty: &Type) -> Option<Vec<String>> {
    match ty {
        Type::Reference(r) => container_inner_segs(&r.elem),
        Type::Paren(p) => container_inner_segs(&p.elem),
        Type::Group(g) => container_inner_segs(&g.elem),
        Type::Slice(s) => type_path_segments(&s.elem),
        Type::Array(a) => type_path_segments(&a.elem),
        Type::Path(tp) if tp.qself.is_none() => {
            let last = tp.path.segments.last()?;
            let PathArguments::AngleBracketed(ab) = &last.arguments else {
                return None;
            };
            let id = &last.ident;
            if id != "Vec" && id != "VecDeque" && id != "Option" && id != "Result" {
                return None;
            }
            ab.args.iter().find_map(|a| match a {
                GenericArgument::Type(t) => type_path_segments(t),
                _ => None,
            })
        }
        _ => None,
    }
}

fn bind_sig_params(local_types: &mut BTreeMap<String, RawTypeHint>, sig: &Signature) {
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            let hint = container_inner_segs(&pt.ty)
                .map(RawTypeHint::Elem)
                .or_else(|| type_path_segments(&pt.ty).map(RawTypeHint::Path));
            bind_local_pat(local_types, &pt.pat, hint);
        }
    }
}

fn record_field_read(
    visitor: &mut FieldReadVisitor<'_>,
    recv_hint: Option<RawTypeHint>,
    field_name: String,
) {
    if let Some(hint) = recv_hint {
        visitor.typed_reads.push(RawTypedRead {
            recv_hint: hint,
            field_name,
            rel_path: visitor.rel_path.to_owned(),
            eff_mod: effective_mod_key(visitor.base_mod, &visitor.inline_mods),
            owner_segs: visitor.current_owner.clone(),
            aliases: visitor.aliases.snapshot(),
        });
    } else {
        visitor.untyped_reads.insert(field_name);
    }
}

fn visit_fn_body(
    visitor: &mut FieldReadVisitor<'_>,
    attrs: &[syn::Attribute],
    sig: &Signature,
    block: &syn::Block,
) {
    if attrs_have_cfg_test(attrs) || is_test_fn(attrs) {
        return;
    }
    let prev = std::mem::take(&mut visitor.local_types);
    bind_sig_params(&mut visitor.local_types, sig);
    visitor.visit_block(block);
    visitor.local_types = prev;
}

impl<'ast> Visit<'ast> for FieldReadVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        if let Some((_, inner)) = &node.content {
            self.inline_mods.push(node.ident.to_string());
            let prev_aliases = std::mem::take(&mut self.aliases);
            let prev_owner = std::mem::take(&mut self.current_owner);
            let prev_locals = std::mem::take(&mut self.local_types);
            self.aliases.push_item_uses(inner);
            for item in inner {
                self.visit_item(item);
            }
            self.local_types = prev_locals;
            self.current_owner = prev_owner;
            self.aliases = prev_aliases;
            drop(self.inline_mods.pop());
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        visit_fn_body(self, &node.attrs, &node.sig, &node.block);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if attrs_have_cfg_test(&node.attrs)
            || node
                .trait_
                .as_ref()
                .and_then(|(_, p, _)| p.segments.last())
                .is_some_and(|s| s.ident == "Default")
        {
            return;
        }
        let prev_owner =
            std::mem::replace(&mut self.current_owner, type_path_segments(&node.self_ty));
        node.items.iter().for_each(|ii| self.visit_impl_item(ii));
        self.current_owner = prev_owner;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        visit_fn_body(self, &node.attrs, &node.sig, &node.block);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let prev = self.local_types.clone();
        self.aliases.push_block_uses(node);
        visit::visit_block(self, node);
        self.aliases.pop();
        self.local_types = prev;
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let hint = node
            .init
            .as_ref()
            .and_then(|i| self.infer_expr_hint(&i.expr));
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            init.diverge
                .iter()
                .for_each(|(_, div)| self.visit_expr(div));
        }
        bind_local_pat(&mut self.local_types, &node.pat, hint);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        let elem = self.infer_elem_hint(&node.expr);
        self.visit_expr(&node.expr);
        let prev = self.local_types.clone();
        bind_local_pat(&mut self.local_types, &node.pat, elem);
        self.visit_block(&node.body);
        self.local_types = prev;
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        let inner = self.infer_elem_hint(&node.expr);
        self.visit_expr(&node.expr);
        if let Pat::TupleStruct(ts) = &*node.pat
            && ts.elems.len() == 1
            && ts
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Some" || s.ident == "Ok")
            && let Some(first) = ts.elems.first()
        {
            bind_local_pat(&mut self.local_types, first, inner);
        } else {
            bind_local_pat(&mut self.local_types, &node.pat, None);
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let prev = self.local_types.clone();
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.local_types = prev;
        node.else_branch
            .iter()
            .for_each(|(_, el)| self.visit_expr(el));
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        let prev = self.local_types.clone();
        self.visit_expr(&node.cond);
        self.visit_block(&node.body);
        self.local_types = prev;
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let prev = self.local_types.clone();
        for inp in &node.inputs {
            bind_local_pat(&mut self.local_types, inp, None);
        }
        self.visit_expr(&node.body);
        self.local_types = prev;
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        let prev = self.local_types.clone();
        bind_local_pat(&mut self.local_types, &node.pat, None);
        visit::visit_arm(self, node);
        self.local_types = prev;
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let Member::Named(id) = &node.member {
            let hint = self.infer_expr_hint(&node.base);
            record_field_read(self, hint, id.to_string());
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        let lhs = match &*node.left {
            Expr::Paren(p) => &p.expr,
            Expr::Group(g) => &g.expr,
            o => o,
        };
        self.visit_expr(match lhs {
            Expr::Field(ef) => &ef.base,
            o => o,
        });
        self.visit_expr(&node.right);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        node.fields.iter().for_each(|fv| self.visit_expr(&fv.expr));
        node.rest.iter().for_each(|r| self.visit_expr(r));
    }

    fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
        let hint = Some(RawTypeHint::Path(path_segments(&node.path)));
        for fp in &node.fields {
            if let Member::Named(id) = &fp.member
                && !is_ignored_pat(&fp.pat)
            {
                record_field_read(self, hint.clone(), id.to_string());
            }
            self.visit_pat(&fp.pat);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let mut pairs = Vec::new();
        collect_macro_dot_fields(mac.tokens.clone(), &mut pairs);
        for (base, field) in pairs {
            let hint = base.and_then(|name| self.hint_for_ident(&name));
            record_field_read(self, hint, field);
        }
    }
}
