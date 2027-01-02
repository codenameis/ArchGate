mod hollow_method;

use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{
    Attribute, Block, Expr, FnArg, GenericArgument, ImplItem, Item, Member, Pat, PathArguments,
    ReturnType, Signature, Stmt, Type,
};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::super::match_cqs_signals::push_sig;
use super::super::mod_index::{ModKey, WorkspaceModIndex};
use super::super::signals::SignalFinding;
use super::ast_scope::{
    AliasSnapshot, CfgModIndex, ScopedAliases, effective_mod_key, file_mod_key, resolve_type_key,
    type_leaf_ident, type_path_segments,
};
use hollow_method::{
    HollowMethodHit, HollowResolveCtx, HollowScanSite, detect_hollow_method, has_cfg,
};

const MIN_DELEGATION_HOPS: usize = 3;
const MAX_DELEGATION_DEPTH: usize = 8;
const MIN_WRAPPER_METHODS: usize = 4;
const MIN_MIRROR_DTO_FIELDS: usize = 4;
const SKIP_FORWARDER_NAMES: &str =
    "new default from try_from into as_ref as_mut deref deref_mut clone";
const DTO_DERIVES: [&str; 5] = ["Serialize", "Deserialize", "Parser", "Args", "Subcommand"];

struct RawMethodCount {
    rel_path: String,
    eff_mod: ModKey,
    owner_segs: Vec<String>,
    aliases: AliasSnapshot,
    method: String,
}

#[derive(Default)]
pub(super) struct CohesionSignalCollector {
    dto_structs: BTreeSet<(String, String)>,
    forwarders: BTreeMap<String, ForwarderInfo>,
    short_fn_index: BTreeMap<String, BTreeMap<String, Option<String>>>,
    wrapper_candidates: Vec<WrapperStructFact>,
    mirror_dtos: Vec<MirrorDtoHit>,
    hollow_methods: Vec<(Option<usize>, HollowMethodHit)>,
    raw_method_counts: Vec<RawMethodCount>,
}

struct ForwarderInfo {
    file: String,
    line: usize,
    in_scope: bool,
    crate_key: String,
    mod_stem: String,
    owner_type: Option<String>,
    display_name: String,
    callee_raw: String,
    callee_is_self_field: bool,
}

struct WrapperStructFact {
    file: String,
    line: usize,
    in_scope: bool,
    struct_name: String,
    field_count: usize,
    total_methods: usize,
    field_delegations: BTreeMap<String, usize>,
}

struct MirrorDtoHit {
    file: String,
    line: usize,
    in_scope: bool,
    crate_key: String,
    src_type: String,
    dst_type: String,
    field_count: usize,
}

struct FileScanCtx<'a> {
    crate_key: &'a str,
    mod_stem: &'a str,
    rel_path: &'a str,
    base_mod: &'a ModKey,
    in_scope: bool,
    under_cfg: bool,
    local_structs: &'a BTreeMap<String, (usize, bool, usize)>,
}

#[derive(Clone, Copy)]
struct ForwarderTarget<'a> {
    owner: Option<&'a str>,
    short: &'a str,
    full_key: &'a str,
}

impl CohesionSignalCollector {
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
        let crate_key = rel_path
            .split_once("/src/")
            .map_or_else(String::new, |(p, _)| p.to_owned());
        let mod_stem = file_mod_stem(rel_path);
        let base_mod = file_mod_key(mod_idx, rel_path);
        let mut local_structs = BTreeMap::new();
        collect_local_structs(
            &ast.items,
            &crate_key,
            &mut local_structs,
            &mut self.dto_structs,
        );
        let ctx = FileScanCtx {
            crate_key: &crate_key,
            mod_stem: &mod_stem,
            rel_path,
            base_mod: &base_mod,
            in_scope,
            under_cfg: has_cfg(&ast.attrs),
            local_structs: &local_structs,
        };
        let mut inline_mods = Vec::new();
        let mut aliases = ScopedAliases::default();
        aliases.push_item_uses(&ast.items);
        self.visit_items(&ast.items, &ctx, &mut inline_mods, &mut aliases);
        aliases.pop();
    }

    pub(super) fn finish(
        self,
        mod_idx: &WorkspaceModIndex<'_>,
        cfg_mods: &CfgModIndex,
        findings: &mut Vec<SignalFinding>,
    ) {
        self.emit_delegation_chains(findings);
        self.emit_wrapper_structs(findings);
        self.emit_mirror_dtos(findings);
        let mut type_counts = BTreeMap::new();
        let mut resolved_owners = Vec::with_capacity(self.raw_method_counts.len());
        for item in &self.raw_method_counts {
            let exp = item.aliases.expand_path(&item.owner_segs);
            let key = resolve_type_key(mod_idx, cfg_mods, &item.rel_path, &item.eff_mod, &exp);
            if let Some(k) = &key {
                *type_counts
                    .entry((k.clone(), item.method.clone()))
                    .or_insert(0) += 1;
            }
            resolved_owners.push(key);
        }
        let resolved_hits: Vec<HollowMethodHit> = self
            .hollow_methods
            .into_iter()
            .map(|(raw_idx, mut hit)| {
                hit.owner_key = raw_idx.and_then(|i| resolved_owners.get(i).cloned().flatten());
                hit
            })
            .collect();
        let hctx = HollowResolveCtx {
            cfg_mods,
            type_counts: &type_counts,
        };
        hollow_method::emit_hollow_methods(&resolved_hits, &hctx, findings);
    }

    fn visit_items(
        &mut self,
        items: &[Item],
        ctx: &FileScanCtx<'_>,
        inline_mods: &mut Vec<String>,
        aliases: &mut ScopedAliases,
    ) {
        for item in items {
            match item {
                Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                    if let Some((_, inner)) = &m.content {
                        let sub_mod = format!("{}::{}", ctx.mod_stem, m.ident);
                        let sub_ctx = FileScanCtx {
                            mod_stem: &sub_mod,
                            under_cfg: ctx.under_cfg || has_cfg(&m.attrs),
                            ..*ctx
                        };
                        inline_mods.push(m.ident.to_string());
                        let prev_aliases = std::mem::take(aliases);
                        aliases.push_item_uses(inner);
                        self.visit_items(inner, &sub_ctx, inline_mods, aliases);
                        *aliases = prev_aliases;
                        drop(inline_mods.pop());
                    }
                }
                Item::Fn(f)
                    if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
                {
                    let short = f.sig.ident.to_string();
                    let full_key = format!("{}::{}::{short}", ctx.crate_key, ctx.mod_stem);
                    self.register_short_fn(ctx.crate_key, &short, &full_key);
                    self.record_forwarder(
                        ForwarderTarget {
                            owner: None,
                            short: &short,
                            full_key: &full_key,
                        },
                        &f.sig,
                        &f.block,
                        ctx,
                    );
                }
                Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                    self.record_impl_item(imp, ctx, inline_mods, aliases);
                }
                _ => {}
            }
        }
    }

    fn record_impl_item(
        &mut self,
        imp: &syn::ItemImpl,
        ctx: &FileScanCtx<'_>,
        inline_mods: &[String],
        aliases: &ScopedAliases,
    ) {
        let owner = type_leaf_ident(&imp.self_ty);
        if let Some((_, tpath, _)) = &imp.trait_ {
            if tpath.segments.last().is_some_and(|s| s.ident == "From")
                && let Some(src_ty) = first_generic_type_arg(tpath)
                && let Some(hit) = detect_from_mirror_dto(src_ty, &owner, imp, ctx)
            {
                self.mirror_dtos.push(hit);
            }
            return;
        }
        let eff_mod = effective_mod_key(ctx.base_mod, inline_mods);
        let owner_segs = type_path_segments(&imp.self_ty);
        let owner_snap = aliases.snapshot();
        let is_transparent = ctx.local_structs.get(&owner).is_some_and(|(_, tr, _)| *tr);
        let mut total_methods = 0usize;
        let mut field_delegations: BTreeMap<String, usize> = BTreeMap::new();
        for ii in &imp.items {
            let ImplItem::Fn(f) = ii else { continue };
            if attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr) {
                continue;
            }
            let short = f.sig.ident.to_string();
            let full_key = format!("{}::{}::{owner}::{short}", ctx.crate_key, ctx.mod_stem);
            self.register_short_fn(ctx.crate_key, &short, &full_key);
            let raw_idx = owner_segs.as_ref().map(|segs| {
                let idx = self.raw_method_counts.len();
                self.raw_method_counts.push(RawMethodCount {
                    rel_path: ctx.rel_path.to_owned(),
                    eff_mod: eff_mod.clone(),
                    owner_segs: segs.clone(),
                    aliases: owner_snap.clone(),
                    method: short.clone(),
                });
                idx
            });
            if !ctx.under_cfg
                && !has_cfg(&imp.attrs)
                && !owner.is_empty()
                && let Some(hit) = detect_hollow_method(
                    &owner,
                    None,
                    f,
                    HollowScanSite {
                        mod_key: &eff_mod,
                        rel_path: ctx.rel_path,
                        in_scope: ctx.in_scope,
                    },
                )
            {
                self.hollow_methods.push((raw_idx, hit));
            }
            if !is_transparent && !SKIP_FORWARDER_NAMES.split(' ').any(|n| n == short) {
                if !is_simple_field_getter(&f.sig, &f.block) && !is_zero_arg_bool_getter(&f.sig) {
                    total_methods += 1;
                    if !is_generic_boundary(&f.sig)
                        && let Some(field) = match_self_field_delegation(&f.sig, &f.block)
                    {
                        *field_delegations.entry(field).or_insert(0) += 1;
                    }
                }
                self.record_forwarder(
                    ForwarderTarget {
                        owner: Some(&owner),
                        short: &short,
                        full_key: &full_key,
                    },
                    &f.sig,
                    &f.block,
                    ctx,
                );
            }
            if let Some(hit) = detect_inherent_mirror_dto(&owner, &f.sig, &f.block, ctx) {
                self.mirror_dtos.push(hit);
            }
        }
        if !is_transparent && total_methods >= MIN_WRAPPER_METHODS && !field_delegations.is_empty()
        {
            let (line, _, field_count) = ctx.local_structs.get(&owner).copied().unwrap_or((
                imp.span().start().line,
                false,
                1,
            ));
            self.wrapper_candidates.push(WrapperStructFact {
                file: ctx.rel_path.to_owned(),
                line,
                in_scope: ctx.in_scope,
                struct_name: owner,
                field_count,
                total_methods,
                field_delegations,
            });
        }
    }

    fn register_short_fn(&mut self, crate_key: &str, short: &str, full_key: &str) {
        let map = self.short_fn_index.entry(crate_key.to_owned()).or_default();
        match map.get(short) {
            None => {
                map.insert(short.to_owned(), Some(full_key.to_owned()));
            }
            Some(Some(existing)) if existing != full_key => {
                map.insert(short.to_owned(), None);
            }
            _ => {}
        }
    }

    fn record_forwarder(
        &mut self,
        target: ForwarderTarget<'_>,
        sig: &Signature,
        block: &Block,
        ctx: &FileScanCtx<'_>,
    ) {
        if SKIP_FORWARDER_NAMES.split(' ').any(|n| n == target.short) || is_generic_boundary(sig) {
            return;
        }
        let Some((callee_raw, callee_is_self_field)) = match_one_line_forwarder(sig, block) else {
            return;
        };
        let display_name = target.owner.map_or_else(
            || target.short.to_owned(),
            |o| format!("{o}::{}", target.short),
        );
        self.forwarders.insert(
            target.full_key.to_owned(),
            ForwarderInfo {
                file: ctx.rel_path.to_owned(),
                line: sig.ident.span().start().line,
                in_scope: ctx.in_scope,
                crate_key: ctx.crate_key.to_owned(),
                mod_stem: ctx.mod_stem.to_owned(),
                owner_type: target.owner.map(str::to_owned),
                display_name,
                callee_raw,
                callee_is_self_field,
            },
        );
    }

    fn emit_delegation_chains(&self, findings: &mut Vec<SignalFinding>) {
        for (start_key, info) in &self.forwarders {
            if !info.in_scope {
                continue;
            }
            let mut visited = BTreeSet::from([start_key.clone()]);
            let mut chain = vec![info.display_name.clone()];
            let mut cur_info = info;
            while chain.len() < MAX_DELEGATION_DEPTH {
                let Some(next_key) = self.resolve_forwarder_callee(cur_info) else {
                    if chain.len() >= MIN_DELEGATION_HOPS {
                        chain.push(cur_info.callee_raw.clone());
                    }
                    break;
                };
                if !visited.insert(next_key.clone()) {
                    break;
                }
                let Some(next_info) = self.forwarders.get(&next_key) else {
                    break;
                };
                chain.push(next_info.display_name.clone());
                cur_info = next_info;
            }
            let hops = chain.len().saturating_sub(1);
            if hops >= MIN_DELEGATION_HOPS {
                push_sig(
                    findings,
                    "SIG-SHALLOW-WRAPPER-001",
                    &info.file,
                    info.line,
                    format!("chain:{}", info.display_name),
                    format!(
                        "{hops}-hop 1-line delegation chain ({}) without invariant or boundary transformation",
                        chain.join(" -> ")
                    ),
                );
            }
        }
    }

    fn resolve_forwarder_callee(&self, info: &ForwarderInfo) -> Option<String> {
        if info.callee_is_self_field {
            return None;
        }
        let target = info.callee_raw.as_str();
        if let Some(method) = target.strip_prefix("self.")
            && let Some(owner) = &info.owner_type
        {
            let k = format!("{}::{}::{owner}::{method}", info.crate_key, info.mod_stem);
            return self.forwarders.contains_key(&k).then_some(k);
        }
        if let Some(rest) = target.strip_prefix("Self::")
            && let Some(owner) = &info.owner_type
        {
            let k = format!("{}::{}::{owner}::{rest}", info.crate_key, info.mod_stem);
            return self.forwarders.contains_key(&k).then_some(k);
        }
        if !target.contains("::") {
            let local = format!("{}::{}::{target}", info.crate_key, info.mod_stem);
            if self.forwarders.contains_key(&local) {
                return Some(local);
            }
            return self
                .short_fn_index
                .get(&info.crate_key)
                .and_then(|m| m.get(target))
                .and_then(Clone::clone)
                .filter(|k| self.forwarders.contains_key(k));
        }
        let parts: Vec<&str> = target.split("::").collect();
        if let [owner, method] = parts.as_slice() {
            let k = format!("{}::{}::{owner}::{method}", info.crate_key, info.mod_stem);
            if self.forwarders.contains_key(&k) {
                return Some(k);
            }
        }
        None
    }

    fn emit_wrapper_structs(&self, findings: &mut Vec<SignalFinding>) {
        for cand in &self.wrapper_candidates {
            if !cand.in_scope {
                continue;
            }
            let Some((field, delegated)) = cand.field_delegations.iter().max_by_key(|(_, c)| *c)
            else {
                continue;
            };
            let is_shallow = if cand.field_count >= 2 {
                delegated.saturating_mul(4) >= cand.total_methods.saturating_mul(3)
                    && *delegated >= 4
            } else {
                delegated.saturating_mul(2) >= cand.total_methods && *delegated >= 2
            };
            if is_shallow {
                push_sig(
                    findings,
                    "SIG-SHALLOW-WRAPPER-001",
                    &cand.file,
                    cand.line,
                    format!("struct:{}", cand.struct_name),
                    format!(
                        "shallow wrapper struct `{}` delegates {delegated}/{} inherent methods (>= 50%) verbatim to `self.{field}`",
                        cand.struct_name, cand.total_methods
                    ),
                );
            }
        }
    }

    fn emit_mirror_dtos(&self, findings: &mut Vec<SignalFinding>) {
        for hit in &self.mirror_dtos {
            if !hit.in_scope {
                continue;
            }
            let src_dto = self
                .dto_structs
                .contains(&(hit.crate_key.clone(), hit.src_type.clone()));
            let dst_dto = self
                .dto_structs
                .contains(&(hit.crate_key.clone(), hit.dst_type.clone()));
            if src_dto || dst_dto {
                continue;
            }
            push_sig(
                findings,
                "SIG-MIRROR-DTO-001",
                &hit.file,
                hit.line,
                format!("{}->{}", hit.src_type, hit.dst_type),
                format!(
                    "1:1 copy conversion `{}` -> `{}` duplicates {} fields with no validation or external serde/clap boundary",
                    hit.src_type, hit.dst_type, hit.field_count
                ),
            );
        }
    }
}

fn collect_local_structs(
    items: &[Item],
    crate_key: &str,
    local: &mut BTreeMap<String, (usize, bool, usize)>,
    dtos: &mut BTreeSet<(String, String)>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_local_structs(inner, crate_key, local, dtos);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                let name = s.ident.to_string();
                let is_transparent = has_repr_transparent(&s.attrs);
                if has_any_derive(&s.attrs, &DTO_DERIVES) {
                    dtos.insert((crate_key.to_owned(), name.clone()));
                }
                local.insert(
                    name,
                    (s.ident.span().start().line, is_transparent, s.fields.len()),
                );
            }
            _ => {}
        }
    }
}

fn file_mod_stem(rel_path: &str) -> String {
    let tail = rel_path.split_once("/src/").map_or_else(
        || rel_path.strip_prefix("src/").unwrap_or(rel_path),
        |(_, t)| t,
    );
    tail.strip_suffix(".rs").unwrap_or(tail).replace('/', "::")
}

fn has_any_derive(attrs: &[Attribute], targets: &[&str]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("derive")
            && attr.meta.require_list().is_ok_and(|list| {
                let text = list.tokens.to_string();
                targets.iter().any(|t| text.contains(t))
            })
    })
}

fn has_repr_transparent(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("repr")
            && attr
                .meta
                .require_list()
                .is_ok_and(|list| list.tokens.to_string().contains("transparent"))
    })
}

fn is_generic_boundary(sig: &Signature) -> bool {
    sig.generics.type_params().next().is_some()
        || sig.inputs.iter().any(|arg| {
            matches!(arg, FnArg::Typed(pt) if matches!(pt.ty.as_ref(), Type::ImplTrait(_))
                || matches!(pt.ty.as_ref(), Type::Reference(r) if matches!(r.elem.as_ref(), Type::ImplTrait(_))))
        })
}

fn extract_forwarded_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        Expr::Reference(r) => extract_forwarded_ident(&r.expr),
        _ => None,
    }
}

fn extract_param_idents(sig: &Signature) -> Option<Vec<String>> {
    let mut params = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            let Pat::Ident(pi) = pt.pat.as_ref() else {
                return None;
            };
            params.push(pi.ident.to_string());
        }
    }
    Some(params)
}

fn match_one_line_forwarder(sig: &Signature, block: &Block) -> Option<(String, bool)> {
    let params = extract_param_idents(sig)?;
    let [Stmt::Expr(expr, _)] = block.stmts.as_slice() else {
        return None;
    };
    match expr {
        Expr::Call(call) => {
            let Expr::Path(callee_path) = call.func.as_ref() else {
                return None;
            };
            let last = callee_path.path.segments.last()?.ident.to_string();
            if !last.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                || call.args.len() != params.len()
            {
                return None;
            }
            let forwarded = call
                .args
                .iter()
                .zip(params.iter())
                .all(|(a, p)| extract_forwarded_ident(a).as_deref() == Some(p.as_str()));
            if !forwarded {
                return None;
            }
            let joined = callee_path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            Some((joined, false))
        }
        Expr::MethodCall(mc) => {
            let is_self = matches!(mc.receiver.as_ref(), Expr::Path(p) if p.path.is_ident("self"));
            let is_self_field = matches!(mc.receiver.as_ref(), Expr::Field(f) if matches!(f.base.as_ref(), Expr::Path(p) if p.path.is_ident("self")));
            if (!is_self && !is_self_field) || mc.args.len() != params.len() {
                return None;
            }
            let forwarded = mc
                .args
                .iter()
                .zip(params.iter())
                .all(|(a, p)| extract_forwarded_ident(a).as_deref() == Some(p.as_str()));
            forwarded.then(|| (format!("self.{}", mc.method), is_self_field))
        }
        _ => None,
    }
}

fn match_self_field_delegation(sig: &Signature, block: &Block) -> Option<String> {
    let params = extract_param_idents(sig)?;
    let [Stmt::Expr(Expr::MethodCall(mc), _)] = block.stmts.as_slice() else {
        return None;
    };
    let Expr::Field(f) = mc.receiver.as_ref() else {
        return None;
    };
    let Expr::Path(base) = f.base.as_ref() else {
        return None;
    };
    if !base.path.is_ident("self") || mc.args.len() != params.len() {
        return None;
    }
    let forwarded = mc
        .args
        .iter()
        .zip(params.iter())
        .all(|(a, p)| extract_forwarded_ident(a).as_deref() == Some(p.as_str()));
    if !forwarded {
        return None;
    }
    match &f.member {
        Member::Named(id) => Some(id.to_string()),
        Member::Unnamed(idx) => Some(idx.index.to_string()),
    }
}

fn is_simple_field_getter(sig: &Signature, block: &Block) -> bool {
    sig.inputs.iter().all(|a| !matches!(a, FnArg::Typed(_)))
        && matches!(
            block.stmts.as_slice(),
            [Stmt::Expr(Expr::Field(_) | Expr::Reference(_), _)]
        )
}

fn is_zero_arg_bool_getter(sig: &Signature) -> bool {
    sig.inputs.iter().all(|a| !matches!(a, FnArg::Typed(_)))
        && matches!(&sig.output, ReturnType::Type(_, ty) if type_leaf_ident(ty) == "bool")
}

fn detect_from_mirror_dto(
    src_type: String,
    dst_type: &str,
    imp: &syn::ItemImpl,
    ctx: &FileScanCtx<'_>,
) -> Option<MirrorDtoHit> {
    let f = imp.items.iter().find_map(|ii| match ii {
        ImplItem::Fn(m) if m.sig.ident == "from" => Some(m),
        _ => None,
    })?;
    let param_ident = match f.sig.inputs.first()? {
        FnArg::Typed(pt) => match pt.pat.as_ref() {
            Pat::Ident(pi) => pi.ident.to_string(),
            _ => return None,
        },
        FnArg::Receiver(_) => return None,
    };
    let field_count = count_pure_mirror_fields(&f.block, &param_ident)?;
    Some(MirrorDtoHit {
        file: ctx.rel_path.to_owned(),
        line: imp.span().start().line,
        in_scope: ctx.in_scope,
        crate_key: ctx.crate_key.to_owned(),
        src_type,
        dst_type: dst_type.to_owned(),
        field_count,
    })
}

fn detect_inherent_mirror_dto(
    owner: &str,
    sig: &Signature,
    block: &Block,
    ctx: &FileScanCtx<'_>,
) -> Option<MirrorDtoHit> {
    let name = sig.ident.to_string();
    if (!name.starts_with("to_") && !name.starts_with("into_")) || sig.receiver().is_none() {
        return None;
    }
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return None;
    };
    let dst_type = type_leaf_ident(ret_ty);
    if dst_type.is_empty()
        || dst_type == owner
        || matches!(dst_type.as_str(), "Result" | "Option" | "String" | "Self")
    {
        return None;
    }
    let field_count = count_pure_mirror_fields(block, "self")?;
    Some(MirrorDtoHit {
        file: ctx.rel_path.to_owned(),
        line: sig.ident.span().start().line,
        in_scope: ctx.in_scope,
        crate_key: ctx.crate_key.to_owned(),
        src_type: owner.to_owned(),
        dst_type,
        field_count,
    })
}

fn count_pure_mirror_fields(block: &Block, src_ident: &str) -> Option<usize> {
    let [Stmt::Expr(Expr::Struct(st), _)] = block.stmts.as_slice() else {
        return None;
    };
    if st.rest.is_some() || st.fields.len() < MIN_MIRROR_DTO_FIELDS {
        return None;
    }
    let all_mirror = st.fields.iter().all(|fv| {
        let Member::Named(dst_field) = &fv.member else {
            return false;
        };
        expr_is_direct_field_copy(&fv.expr, src_ident, &dst_field.to_string())
    });
    all_mirror.then_some(st.fields.len())
}

fn expr_is_direct_field_copy(expr: &Expr, src_ident: &str, expected_field: &str) -> bool {
    match expr {
        Expr::Field(ef) => {
            matches!(&ef.member, Member::Named(id) if id == expected_field)
                && matches!(ef.base.as_ref(), Expr::Path(p) if p.path.is_ident(src_ident))
        }
        Expr::MethodCall(mc) => {
            mc.args.is_empty()
                && matches!(
                    mc.method.to_string().as_str(),
                    "clone" | "into" | "to_owned" | "to_string"
                )
                && expr_is_direct_field_copy(&mc.receiver, src_ident, expected_field)
        }
        _ => false,
    }
}

fn first_generic_type_arg(path: &syn::Path) -> Option<String> {
    let last = path.segments.last()?;
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return None;
    };
    ab.args.iter().find_map(|arg| match arg {
        GenericArgument::Type(ty) => Some(type_leaf_ident(ty)),
        _ => None,
    })
}
