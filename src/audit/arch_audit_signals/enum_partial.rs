use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprMatch, Fields, ImplItem, Item, Member, Pat, Stmt, Visibility};

use crate::graph::rules::attrs_have_cfg_test;

use super::super::match_cqs_signals::push_sig;
use super::super::mod_index::{ModKey, WorkspaceModIndex};
use super::super::signals::SignalFinding;
use super::ast_scope::{
    AliasSnapshot, CfgModIndex, ScopedAliases, TypeKey, effective_mod_key, file_mod_key,
    has_any_cfg_attr, is_exhaustive_hash_or_eq_fn, is_ignored_pat, is_test_fn, path_segments,
    peel_expr_root_ident, resolve_type_key, substitute_self_segs, type_path_segments,
};

#[derive(Default)]
pub(super) struct EnumPartialCollector {
    enum_all_variants: BTreeMap<TypeKey, BTreeSet<String>>,
    variant_defs: BTreeMap<(TypeKey, String), BTreeSet<String>>,
    sites: Vec<MatchStructArmSite>,
}

struct MatchStructArmSite {
    file: String,
    line: usize,
    fn_id: (String, usize),
    eff_mod: ModKey,
    owner_segs: Option<Vec<String>>,
    in_scope: bool,
    path_segs: Vec<String>,
    aliases: AliasSnapshot,
    mentioned: BTreeSet<String>,
    actively_bound: BTreeSet<String>,
    has_rest: bool,
    arm_variants: Vec<Vec<String>>,
    scrutinee_methods: BTreeSet<String>,
}

struct ResolvedSite {
    enum_key: TypeKey,
    variant_name: String,
    site_idx: usize,
}

struct PeerSite {
    fn_id: (String, usize),
    line: usize,
    has_rest: bool,
    bound: BTreeSet<String>,
}

impl EnumPartialCollector {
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
        let mut inline_mods = Vec::new();
        self.collect_enum_defs(
            &ast.items,
            &base_mod,
            &mut inline_mods,
            has_any_cfg_attr(&ast.attrs),
        );
        let mut visitor = MatchArmVisitor {
            rel_path,
            base_mod: &base_mod,
            inline_mods: Vec::new(),
            aliases: ScopedAliases::default(),
            current_owner: None,
            current_fn_name: String::new(),
            fn_id: (rel_path.to_owned(), 0),
            in_scope,
            handled_matches: BTreeSet::new(),
            sites: &mut self.sites,
        };
        visitor.aliases.push_item_uses(&ast.items);
        visitor.visit_file(ast);
        visitor.aliases.pop();
    }

    pub(super) fn finish(
        self,
        mod_idx: &WorkspaceModIndex<'_>,
        cfg_mods: &CfgModIndex,
        scope_files: Option<&BTreeSet<String>>,
        findings: &mut Vec<SignalFinding>,
    ) {
        let resolved: Vec<ResolvedSite> = self
            .sites
            .iter()
            .enumerate()
            .filter_map(|(site_idx, site)| {
                let (enum_key, variant_name) = resolve_site_variant(
                    &self.enum_all_variants,
                    &self.variant_defs,
                    mod_idx,
                    cfg_mods,
                    site,
                )?;
                if cfg_mods.is_mod_cfg_gated(&enum_key.0) {
                    return None;
                }
                Some(ResolvedSite {
                    enum_key,
                    variant_name,
                    site_idx,
                })
            })
            .collect();

        let mut consumers: BTreeMap<(TypeKey, String), Vec<PeerSite>> = BTreeMap::new();
        for item in &resolved {
            let Some(site) = self.sites.get(item.site_idx) else {
                continue;
            };
            consumers
                .entry((item.enum_key.clone(), item.variant_name.clone()))
                .or_default()
                .push(PeerSite {
                    fn_id: site.fn_id.clone(),
                    line: site.line,
                    has_rest: site.has_rest,
                    bound: site.actively_bound.clone(),
                });
        }

        let mut emitted: BTreeSet<(String, usize, TypeKey, String)> = BTreeSet::new();
        for item in &resolved {
            let Some(site) = self.sites.get(item.site_idx) else {
                continue;
            };
            let var_key = (item.enum_key.clone(), item.variant_name.clone());
            let Some(def_fields) = self.variant_defs.get(&var_key) else {
                continue;
            };
            if !site.has_rest
                || !site.in_scope
                || scope_files.is_some_and(|s| !s.contains(&site.file))
                || site.actively_bound.len() < 2
                || site.actively_bound.len() * 2 < def_fields.len()
            {
                continue;
            }
            let Some(peers) = consumers.get(&var_key) else {
                continue;
            };
            let mut omitted: Vec<(String, String, usize)> = Vec::new();
            for field in def_fields {
                if site.mentioned.contains(field) || site.scrutinee_methods.contains(field) {
                    continue;
                }
                if let Some(peer) = peers.iter().find(|p| {
                    !p.has_rest
                        && p.fn_id != site.fn_id
                        && p.bound.contains(field)
                        && !p.bound.is_disjoint(&site.actively_bound)
                }) {
                    omitted.push((field.clone(), peer.fn_id.0.clone(), peer.line));
                }
            }
            if omitted.is_empty() {
                continue;
            }
            let dedup_key = (
                site.file.clone(),
                site.line,
                item.enum_key.clone(),
                item.variant_name.clone(),
            );
            if !emitted.insert(dedup_key) {
                continue;
            }
            let fields_csv = omitted
                .iter()
                .map(|(f, _, _)| f.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let peer_label = omitted.first().map_or_else(String::new, |(_, pf, pl)| {
                if pf == &site.file {
                    format!("line {pl}")
                } else {
                    format!("{pf}:{pl}")
                }
            });
            let enum_name = &item.enum_key.1;
            let variant = &item.variant_name;
            push_sig(
                findings,
                "SIG-PARTIAL-DESTRUCTURE-001",
                &site.file,
                site.line,
                format!("{enum_name}::{variant} missing {fields_csv}"),
                format!(
                    "partial destructure `{enum_name}::{variant} {{ .. }}` silently omits `{fields_csv}` consumed by peer dispatcher `{peer_label}`; bind or explicitly ignore with `field: _`"
                ),
            );
        }
    }

    fn collect_enum_defs(
        &mut self,
        items: &[Item],
        base_mod: &ModKey,
        inline_mods: &mut Vec<String>,
        under_cfg: bool,
    ) {
        for item in items {
            match item {
                Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) && !has_any_cfg_attr(&m.attrs) => {
                    if let Some((_, inner)) = &m.content {
                        inline_mods.push(m.ident.to_string());
                        self.collect_enum_defs(inner, base_mod, inline_mods, under_cfg);
                        drop(inline_mods.pop());
                    }
                }
                Item::Enum(e)
                    if !under_cfg
                        && !attrs_have_cfg_test(&e.attrs)
                        && !has_any_cfg_attr(&e.attrs)
                        && matches!(e.vis, Visibility::Public(_)) =>
                {
                    let eff_mod = effective_mod_key(base_mod, inline_mods);
                    let enum_key = (eff_mod, e.ident.to_string());
                    let all_entry = self.enum_all_variants.entry(enum_key.clone()).or_default();
                    for v in &e.variants {
                        all_entry.insert(v.ident.to_string());
                        if has_any_cfg_attr(&v.attrs) {
                            continue;
                        }
                        let Fields::Named(named) = &v.fields else {
                            continue;
                        };
                        let fields: BTreeSet<String> = named
                            .named
                            .iter()
                            .filter(|f| !has_any_cfg_attr(&f.attrs))
                            .filter_map(|f| f.ident.as_ref().map(ToString::to_string))
                            .collect();
                        if fields.len() >= 2 {
                            self.variant_defs
                                .insert((enum_key.clone(), v.ident.to_string()), fields);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

struct MatchArmVisitor<'a> {
    rel_path: &'a str,
    base_mod: &'a ModKey,
    inline_mods: Vec<String>,
    aliases: ScopedAliases,
    current_owner: Option<Vec<String>>,
    current_fn_name: String,
    fn_id: (String, usize),
    in_scope: bool,
    handled_matches: BTreeSet<(usize, usize)>,
    sites: &'a mut Vec<MatchStructArmSite>,
}

impl<'ast> Visit<'ast> for MatchArmVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        if let Some((_, inner)) = &node.content {
            self.inline_mods.push(node.ident.to_string());
            let prev_aliases = std::mem::take(&mut self.aliases);
            let prev_owner = std::mem::take(&mut self.current_owner);
            let prev_fn = std::mem::take(&mut self.current_fn_name);
            self.aliases.push_item_uses(inner);
            for item in inner {
                self.visit_item(item);
            }
            self.current_fn_name = prev_fn;
            self.current_owner = prev_owner;
            self.aliases = prev_aliases;
            drop(self.inline_mods.pop());
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if attrs_have_cfg_test(&node.attrs)
            || is_test_fn(&node.attrs)
            || is_exhaustive_hash_or_eq_fn(&node.sig.ident.to_string())
        {
            return;
        }
        let prev = std::mem::replace(
            &mut self.fn_id,
            (self.rel_path.to_owned(), node.sig.ident.span().start().line),
        );
        let prev_fn = std::mem::replace(&mut self.current_fn_name, node.sig.ident.to_string());
        self.visit_block(&node.block);
        self.current_fn_name = prev_fn;
        self.fn_id = prev;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        let is_hash_or_eq = node.trait_.as_ref().is_some_and(|(_, p, _)| {
            p.segments
                .last()
                .is_some_and(|s| matches!(s.ident.to_string().as_str(), "Hash" | "PartialEq"))
        });
        let prev_owner =
            std::mem::replace(&mut self.current_owner, type_path_segments(&node.self_ty));
        for ii in &node.items {
            if let ImplItem::Fn(f) = ii
                && !attrs_have_cfg_test(&f.attrs)
                && !is_test_fn(&f.attrs)
                && !is_hash_or_eq
                && !is_exhaustive_hash_or_eq_fn(&f.sig.ident.to_string())
            {
                let prev = std::mem::replace(
                    &mut self.fn_id,
                    (self.rel_path.to_owned(), f.sig.ident.span().start().line),
                );
                let prev_fn = std::mem::replace(&mut self.current_fn_name, f.sig.ident.to_string());
                self.visit_block(&f.block);
                self.current_fn_name = prev_fn;
                self.fn_id = prev;
            }
        }
        self.current_owner = prev_owner;
    }

    fn visit_block(&mut self, block: &'ast Block) {
        self.aliases.push_block_uses(block);
        for (idx, stmt) in block.stmts.iter().enumerate() {
            let tail = block.stmts.get(idx + 1..).unwrap_or(&[]);
            match stmt {
                Stmt::Expr(expr, _) => {
                    if let Some(m) = peel_match_expr(expr) {
                        self.record_match_with_tail(m, tail);
                    }
                }
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init
                        && let Some(m) = peel_match_expr(&init.expr)
                    {
                        let rebound = peel_expr_root_ident(&m.expr)
                            .is_some_and(|id| pat_binds_ident(&loc.pat, &id));
                        self.record_match_with_tail(m, if rebound { &[] } else { tail });
                    }
                }
                _ => {}
            }
            self.visit_stmt(stmt);
        }
        self.aliases.pop();
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        let sp = node.match_token.span.start();
        if self.handled_matches.insert((sp.line, sp.column)) {
            self.record_match_with_tail(node, &[]);
        }
        visit::visit_expr_match(self, node);
    }
}

impl MatchArmVisitor<'_> {
    fn record_match_with_tail(&mut self, node: &ExprMatch, tail_stmts: &[Stmt]) {
        let sp = node.match_token.span.start();
        self.handled_matches.insert((sp.line, sp.column));
        let scrutinee = peel_expr_root_ident(&node.expr);
        let post_methods = scrutinee
            .as_deref()
            .map_or_default(|id| collect_unshadowed_stmt_methods(id, tail_stmts));
        let mut arm_variants = Vec::new();
        for arm in &node.arms {
            collect_pat_variant_paths(&arm.pat, &mut arm_variants);
        }
        let eff_mod = effective_mod_key(self.base_mod, &self.inline_mods);
        let snap = self.aliases.snapshot();
        for arm in &node.arms {
            let mut scrutinee_methods = post_methods.clone();
            if let Some(id) = scrutinee.as_deref()
                && !pat_binds_ident(&arm.pat, id)
            {
                if let Some((_, guard)) = &arm.guard {
                    collect_unshadowed_expr_methods(id, guard, &mut scrutinee_methods);
                }
                collect_unshadowed_expr_methods(id, &arm.body, &mut scrutinee_methods);
            }
            collect_struct_arm_sites(
                &arm.pat,
                &ArmSiteCtx {
                    rel_path: self.rel_path,
                    fn_id: &self.fn_id,
                    current_fn_name: &self.current_fn_name,
                    arm_body: &arm.body,
                    eff_mod: &eff_mod,
                    owner_segs: self.current_owner.as_deref(),
                    in_scope: self.in_scope,
                    aliases: &snap,
                    arm_variants: &arm_variants,
                    scrutinee_methods: &scrutinee_methods,
                },
                self.sites,
            );
        }
    }
}

#[derive(Clone, Copy)]
struct ArmSiteCtx<'a> {
    rel_path: &'a str,
    fn_id: &'a (String, usize),
    current_fn_name: &'a str,
    arm_body: &'a Expr,
    eff_mod: &'a ModKey,
    owner_segs: Option<&'a [String]>,
    in_scope: bool,
    aliases: &'a AliasSnapshot,
    arm_variants: &'a [Vec<String>],
    scrutinee_methods: &'a BTreeSet<String>,
}

fn resolve_site_variant(
    enum_all_variants: &BTreeMap<TypeKey, BTreeSet<String>>,
    variant_defs: &BTreeMap<(TypeKey, String), BTreeSet<String>>,
    mod_idx: &WorkspaceModIndex<'_>,
    cfg_mods: &CfgModIndex,
    site: &MatchStructArmSite,
) -> Option<(TypeKey, String)> {
    let variant_name = site.path_segs.last()?.clone();
    let enum_key = if site.path_segs.len() >= 2 {
        let prefix = site.path_segs.get(..site.path_segs.len() - 1)?;
        let sub = substitute_self_segs(prefix, site.owner_segs.as_deref());
        let exp = site.aliases.expand_path(&sub);
        let key = resolve_type_key(mod_idx, cfg_mods, &site.file, &site.eff_mod, &exp)?;
        let def_fields = variant_defs.get(&(key.clone(), variant_name.clone()))?;
        if !site.mentioned.is_subset(def_fields) {
            return None;
        }
        key
    } else {
        let exp = site.aliases.expand_path(&site.path_segs);
        let resolved = if exp.len() >= 2 {
            let prefix = exp.get(..exp.len() - 1)?;
            resolve_type_key(mod_idx, cfg_mods, &site.file, &site.eff_mod, prefix)
        } else {
            let mut found = None;
            for glob in site.aliases.globs_iter() {
                if let Some(gk) =
                    resolve_type_key(mod_idx, cfg_mods, &site.file, &site.eff_mod, glob)
                    && variant_defs.contains_key(&(gk.clone(), variant_name.clone()))
                {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(gk);
                }
            }
            found
        };
        let key = resolved?;
        let def_fields = variant_defs.get(&(key.clone(), variant_name.clone()))?;
        if !site.mentioned.is_subset(def_fields) {
            return None;
        }
        key
    };
    let all_vars = enum_all_variants.get(&enum_key)?;
    let mut distinct: BTreeSet<String> = BTreeSet::new();
    for vp in &site.arm_variants {
        let Some(vleaf) = vp.last() else { continue };
        if !all_vars.contains(vleaf) {
            continue;
        }
        if vp.len() >= 2 {
            let pref = vp.get(..vp.len() - 1).unwrap_or(&[]);
            let sub = substitute_self_segs(pref, site.owner_segs.as_deref());
            let exp = site.aliases.expand_path(&sub);
            if resolve_type_key(mod_idx, cfg_mods, &site.file, &site.eff_mod, &exp).as_ref()
                == Some(&enum_key)
            {
                distinct.insert(vleaf.clone());
            }
        } else {
            distinct.insert(vleaf.clone());
        }
    }
    (distinct.len() >= 2).then_some((enum_key, variant_name))
}

impl AliasSnapshot {
    fn globs_iter(&self) -> impl Iterator<Item = &[String]> {
        self.globs_slice().iter().map(Vec::as_slice)
    }
}

fn collect_struct_arm_sites(pat: &Pat, ctx: &ArmSiteCtx<'_>, out: &mut Vec<MatchStructArmSite>) {
    match pat {
        Pat::Struct(ps) => {
            let path_segs = path_segments(&ps.path);
            if path_segs.is_empty() {
                return;
            }
            let mut mentioned = BTreeSet::new();
            let mut actively_bound = BTreeSet::new();
            let mut bound_locals = BTreeSet::new();
            for fp in &ps.fields {
                if let Member::Named(id) = &fp.member {
                    let name = id.to_string();
                    mentioned.insert(name.clone());
                    if !is_ignored_pat(&fp.pat) {
                        actively_bound.insert(name);
                        if let Some(local) = pat_binding_ident(&fp.pat) {
                            bound_locals.insert(local);
                        }
                    }
                }
            }
            if !actively_bound.is_empty() || ps.rest.is_none() {
                if ps.rest.is_some()
                    && arm_is_pure_recursive_walk(ctx.arm_body, ctx.current_fn_name, &bound_locals)
                {
                    return;
                }
                out.push(MatchStructArmSite {
                    file: ctx.rel_path.to_owned(),
                    line: ps.span().start().line,
                    fn_id: ctx.fn_id.clone(),
                    eff_mod: ctx.eff_mod.clone(),
                    owner_segs: ctx.owner_segs.map(<[String]>::to_vec),
                    in_scope: ctx.in_scope,
                    path_segs,
                    aliases: ctx.aliases.clone(),
                    mentioned,
                    actively_bound,
                    has_rest: ps.rest.is_some(),
                    arm_variants: ctx.arm_variants.to_vec(),
                    scrutinee_methods: ctx.scrutinee_methods.clone(),
                });
            }
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .for_each(|c| collect_struct_arm_sites(c, ctx, out)),
        Pat::Reference(r) => collect_struct_arm_sites(&r.pat, ctx, out),
        Pat::Paren(p) => collect_struct_arm_sites(&p.pat, ctx, out),
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                collect_struct_arm_sites(sub, ctx, out);
            }
        }
        _ => {}
    }
}

fn collect_pat_variant_paths(pat: &Pat, out: &mut Vec<Vec<String>>) {
    match pat {
        Pat::Struct(ps) => out.push(path_segments(&ps.path)),
        Pat::TupleStruct(ts) => out.push(path_segments(&ts.path)),
        Pat::Path(pp) => out.push(path_segments(&pp.path)),
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_variant_paths(sub, out);
            } else {
                let name = pi.ident.to_string();
                if name.chars().next().is_some_and(char::is_uppercase) {
                    out.push(vec![name]);
                }
            }
        }
        Pat::Or(po) => po
            .cases
            .iter()
            .for_each(|c| collect_pat_variant_paths(c, out)),
        Pat::Reference(r) => collect_pat_variant_paths(&r.pat, out),
        Pat::Paren(p) => collect_pat_variant_paths(&p.pat, out),
        _ => {}
    }
}

fn peel_match_expr(mut expr: &Expr) -> Option<&ExprMatch> {
    loop {
        match expr {
            Expr::Match(m) => return Some(m),
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return None,
        }
    }
}

fn pat_binding_ident(mut pat: &Pat) -> Option<String> {
    loop {
        match pat {
            Pat::Reference(r) => pat = &r.pat,
            Pat::Paren(p) => pat = &p.pat,
            Pat::Ident(pi) => return Some(pi.ident.to_string()),
            _ => return None,
        }
    }
}

fn arm_is_pure_recursive_walk(body: &Expr, fn_name: &str, bound_locals: &BTreeSet<String>) -> bool {
    struct RecWalkScan<'a> {
        fn_name: &'a str,
        bound_locals: &'a BTreeSet<String>,
        rec_calls: usize,
        rec_args: BTreeSet<String>,
        has_other_call: bool,
    }
    impl RecWalkScan<'_> {
        fn record_args<'a>(&mut self, args: impl Iterator<Item = &'a Expr>) {
            self.rec_calls += 1;
            for arg in args {
                let inner = match arg {
                    Expr::Try(t) => &t.expr,
                    other => other,
                };
                if let Some(id) = peel_expr_root_ident(inner)
                    && self.bound_locals.contains(&id)
                {
                    self.rec_args.insert(id);
                }
                self.visit_expr(arg);
            }
        }
    }
    impl<'ast> Visit<'ast> for RecWalkScan<'_> {
        fn visit_item(&mut self, _: &'ast Item) {}
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {
            self.has_other_call = true;
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            let is_rec = matches!(
                node.func.as_ref(),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == self.fn_name)
            );
            if is_rec {
                self.record_args(node.args.iter());
            } else {
                self.has_other_call = true;
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let is_self_rec = node.method == self.fn_name
                && matches!(node.receiver.as_ref(), Expr::Path(p) if p.path.is_ident("self"));
            if is_self_rec {
                self.record_args(node.args.iter());
            } else {
                self.has_other_call = true;
            }
        }
    }
    if fn_name.is_empty() || bound_locals.is_empty() {
        return false;
    }
    let mut scan = RecWalkScan {
        fn_name,
        bound_locals,
        rec_calls: 0,
        rec_args: BTreeSet::new(),
        has_other_call: false,
    };
    scan.visit_expr(body);
    scan.rec_calls >= 2 && !scan.has_other_call && bound_locals.is_subset(&scan.rec_args)
}

fn pat_binds_ident(pat: &Pat, target: &str) -> bool {
    match pat {
        Pat::Ident(pi) => {
            pi.ident == target
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, s)| pat_binds_ident(s, target))
        }
        Pat::Reference(r) => pat_binds_ident(&r.pat, target),
        Pat::Paren(p) => pat_binds_ident(&p.pat, target),
        Pat::Tuple(t) => t.elems.iter().any(|e| pat_binds_ident(e, target)),
        Pat::TupleStruct(ts) => ts.elems.iter().any(|e| pat_binds_ident(e, target)),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_binds_ident(&f.pat, target)),
        Pat::Slice(sl) => sl.elems.iter().any(|e| pat_binds_ident(e, target)),
        Pat::Or(po) => po.cases.iter().any(|c| pat_binds_ident(c, target)),
        Pat::Type(pt) => pat_binds_ident(&pt.pat, target),
        _ => false,
    }
}

fn collect_unshadowed_stmt_methods(target: &str, stmts: &[Stmt]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for stmt in stmts {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    collect_unshadowed_expr_methods(target, &init.expr, &mut out);
                    if let Some((_, div)) = &init.diverge {
                        collect_unshadowed_expr_methods(target, div, &mut out);
                    }
                }
                if pat_binds_ident(&loc.pat, target) {
                    break;
                }
            }
            Stmt::Expr(e, _) => collect_unshadowed_expr_methods(target, e, &mut out),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    out
}

fn collect_unshadowed_expr_methods(target: &str, expr: &Expr, out: &mut BTreeSet<String>) {
    struct ScopedMethodScan<'a> {
        target: &'a str,
        shadowed: bool,
        out: &'a mut BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for ScopedMethodScan<'_> {
        fn visit_block(&mut self, node: &'ast Block) {
            if !self.shadowed {
                self.out
                    .extend(collect_unshadowed_stmt_methods(self.target, &node.stmts));
            }
        }
        fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
            self.visit_expr(&node.expr);
            if !self.shadowed && !pat_binds_ident(&node.pat, self.target) {
                self.visit_block(&node.body);
            }
        }
        fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
            self.visit_expr(&node.expr);
            if pat_binds_ident(&node.pat, self.target) {
                self.shadowed = true;
            }
        }
        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            let prev = self.shadowed;
            self.visit_expr(&node.cond);
            if !self.shadowed {
                self.visit_block(&node.then_branch);
            }
            self.shadowed = prev;
            if let Some((_, el)) = &node.else_branch {
                self.visit_expr(el);
            }
        }
        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            let prev = self.shadowed;
            self.visit_expr(&node.cond);
            if !self.shadowed {
                self.visit_block(&node.body);
            }
            self.shadowed = prev;
        }
        fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
            if !node.inputs.iter().any(|p| pat_binds_ident(p, self.target)) {
                self.visit_expr(&node.body);
            }
        }
        fn visit_arm(&mut self, node: &'ast syn::Arm) {
            if !pat_binds_ident(&node.pat, self.target) {
                if let Some((_, g)) = &node.guard {
                    self.visit_expr(g);
                }
                self.visit_expr(&node.body);
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if !self.shadowed
                && peel_expr_root_ident(&node.receiver).as_deref() == Some(self.target)
            {
                self.out.insert(node.method.to_string());
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut scan = ScopedMethodScan {
        target,
        shadowed: false,
        out,
    };
    scan.visit_expr(expr);
}
