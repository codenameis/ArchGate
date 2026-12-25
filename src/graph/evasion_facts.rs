use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, Fields, FnArg, ImplItem, Item, Macro, Pat, Stmt, Type, Visibility,
};

use super::fn_mutation::{attrs_have_non_test_cfg, unwrap_expr, unwrap_type_refs};
use super::module_facts::walk_use_tree;
use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::{
    DeadSilencerFact, FileContentKind, LocalAstSummary, SansIoFact, TupleSmuggleFact,
    UnusedParamFact, sans_io_target_for_segments,
};

const CAPABILITY_SUFFIXES: [&str; 5] = ["Permit", "Token", "Guard", "Witness", "Marker"];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ParamUseState {
    #[default]
    Unused,
    RealUse,
    CfgGuarded,
}

#[derive(Default)]
struct ParamUsage {
    state: ParamUseState,
    discard_line: Option<usize>,
    capability: bool,
}

struct FnWalkCtx<'a> {
    owner: Option<&'a str>,
    is_trait: bool,
    in_cfg: bool,
    aliases: &'a AliasMap,
    overloads: &'a OverloadMap,
}

type AliasMap = BTreeMap<String, Vec<String>>;
type OverloadMap = BTreeMap<(Option<String>, String), usize>;
type DiscardList = Vec<(Option<String>, String, UnusedParamFact)>;

pub(super) fn extract_evasion_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    let has_prod = ast.attrs.iter().any(|a| a.path().is_ident("cfg"))
        || ast.items.iter().any(|it| match it {
            Item::Mod(m) => !attrs_have_cfg_test(&m.attrs),
            Item::Fn(f) => is_prod_fn_attrs(&f.attrs),
            other => super::walk::item_attrs(other).is_none_or(|a| !attrs_have_cfg_test(a)),
        });
    summary.content_kind = if has_prod {
        FileContentKind::HasProdItems
    } else {
        FileContentKind::EmptyOrTestOnly
    };
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let mut aliases = AliasMap::new();
    collect_sans_io_aliases(&ast.items, &mut aliases);
    let mut overloads = OverloadMap::new();
    for pf in &summary.prod_fns {
        *overloads
            .entry((pf.owner_type.clone(), pf.name.clone()))
            .or_insert(0) += 1;
    }
    let mut discards = DiscardList::new();
    let mut env = ProdWalkEnv {
        aliases: &aliases,
        overloads: &overloads,
        summary,
        discards: &mut discards,
    };
    walk_prod_items(&ast.items, false, &mut env);
    for (owner, fn_name, fact) in discards {
        if let Some(pf) = summary
            .prod_fns
            .iter_mut()
            .find(|f| f.owner_type == owner && f.name == fn_name)
            && !pf
                .unused_underscore_params
                .iter()
                .any(|e| e.name == fact.name)
        {
            pf.unused_underscore_params.push(fact);
        }
    }
}

struct ProdWalkEnv<'a> {
    aliases: &'a AliasMap,
    overloads: &'a OverloadMap,
    summary: &'a mut LocalAstSummary,
    discards: &'a mut DiscardList,
}

fn walk_prod_items(items: &[Item], in_cfg: bool, env: &mut ProdWalkEnv<'_>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let next_cfg = in_cfg || attrs_have_non_test_cfg(&m.attrs);
                    walk_prod_items(inner, next_cfg, env);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                if let Fields::Named(named) = &s.fields {
                    let sname = &s.ident;
                    for f in &named.named {
                        if let Some(id) = &f.ident
                            && let Some(reason) = super::test_evasion::tuple_reason(&f.ty)
                        {
                            env.summary.tuple_smuggles.push(TupleSmuggleFact {
                                symbol: format!("{sname}.{id}"),
                                line: id.span().start().line,
                                reason,
                            });
                        }
                    }
                }
            }
            Item::Fn(f) if is_prod_fn_attrs(&f.attrs) => {
                let ctx = FnWalkCtx {
                    owner: None,
                    is_trait: false,
                    in_cfg: in_cfg || attrs_have_non_test_cfg(&f.attrs),
                    aliases: env.aliases,
                    overloads: env.overloads,
                };
                inspect_fn(&ctx, &f.vis, &f.sig, &f.block, env);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = type_leaf_ident(&imp.self_ty);
                let is_trait = imp.trait_.is_some();
                let imp_cfg = in_cfg || attrs_have_non_test_cfg(&imp.attrs);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && is_prod_fn_attrs(&f.attrs)
                    {
                        let ctx = FnWalkCtx {
                            owner: Some(&owner),
                            is_trait,
                            in_cfg: imp_cfg || attrs_have_non_test_cfg(&f.attrs),
                            aliases: env.aliases,
                            overloads: env.overloads,
                        };
                        inspect_fn(&ctx, &f.vis, &f.sig, &f.block, env);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_fn(
    ctx: &FnWalkCtx<'_>,
    vis: &Visibility,
    sig: &syn::Signature,
    block: &Block,
    env: &mut ProdWalkEnv<'_>,
) {
    let summary = &mut *env.summary;
    let discards = &mut *env.discards;
    let name = sig.ident.to_string();
    let line = sig.ident.span().start().line;
    let is_trait = ctx.is_trait;
    let label = ctx
        .owner
        .map_or_else(|| name.clone(), |o| format!("{o}::{name}"));
    if name.starts_with('_') && !name.starts_with("__") && name.len() > 1 && !is_trait {
        summary.dead_silencers.push(DeadSilencerFact {
            kind: "underscore_prod_fn".to_owned(),
            symbol: label.clone(),
            line,
        });
    }
    if !is_trait {
        super::test_evasion::inspect_fn_tuples(&label, sig, line, &mut summary.tuple_smuggles);
    }
    let mut params = BTreeMap::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && let Pat::Ident(pi) = &*pt.pat
            && pi.ident != "_"
        {
            params.insert(
                pi.ident.to_string(),
                ParamUsage {
                    capability: is_capability(&pt.ty),
                    ..ParamUsage::default()
                },
            );
        }
    }
    BodyVisitor {
        aliases: ctx.aliases,
        in_cfg: ctx.in_cfg,
        params: &mut params,
        silencers: &mut summary.dead_silencers,
        sans_io: &mut summary.sans_io_calls,
    }
    .visit_block(block);
    let key = (ctx.owner.map(str::to_owned), name.clone());
    let overloaded = ctx.overloads.get(&key).copied().unwrap_or(0) > 1;
    if !matches!(vis, Visibility::Public(_)) && !is_trait && !overloaded {
        for (pname, u) in params {
            if !u.capability
                && u.state == ParamUseState::Unused
                && let Some(dline) = u.discard_line
            {
                discards.push((
                    key.0.clone(),
                    name.clone(),
                    UnusedParamFact {
                        name: pname,
                        line: dline,
                    },
                ));
            }
        }
    }
}

struct BodyVisitor<'a> {
    aliases: &'a AliasMap,
    in_cfg: bool,
    params: &'a mut BTreeMap<String, ParamUsage>,
    silencers: &'a mut Vec<DeadSilencerFact>,
    sans_io: &'a mut Vec<SansIoFact>,
}

impl BodyVisitor<'_> {
    fn mark_discard(&mut self, ident: &str, line: usize, is_cfg: bool) -> bool {
        let Some(u) = self.params.get_mut(ident) else {
            return false;
        };
        if is_cfg {
            u.state = ParamUseState::CfgGuarded;
        } else {
            u.discard_line.get_or_insert(line);
        }
        true
    }

    fn handle_let_wild(&mut self, local: &syn::Local, is_cfg: bool) {
        let Some(init) = &local.init else { return };
        let line = init.expr.span().start().line;
        if let Expr::Path(ep) = unwrap_expr(&init.expr)
            && let Some(id) = ep.path.get_ident()
            && self.mark_discard(&id.to_string(), line, is_cfg)
        {
            return;
        }
        if !is_cfg && let Some((kind, symbol)) = super::test_evasion::dead_silencer_expr(&init.expr)
        {
            self.silencers.push(DeadSilencerFact {
                kind: kind.to_owned(),
                symbol,
                line,
            });
        }
    }

    fn handle_sink_call(&mut self, call: &syn::ExprCall, is_cfg: bool) -> bool {
        let Expr::Path(ep) = &*call.func else {
            return false;
        };
        let mut it = ep.path.segments.iter().map(|s| s.ident.to_string());
        let is_sink = matches!(
            (
                it.next().as_deref(),
                it.next().as_deref(),
                it.next().as_deref(),
                it.next()
            ),
            (Some("drop" | "black_box"), None, None, None)
                | (Some("std" | "core"), Some("mem"), Some("drop"), None)
                | (Some("std" | "core"), Some("hint"), Some("black_box"), None)
        );
        is_sink
            && call.args.len() == 1
            && call
                .args
                .first()
                .and_then(|a| match unwrap_expr(a) {
                    Expr::Path(ap) => ap.path.get_ident(),
                    _ => None,
                })
                .is_some_and(|id| {
                    self.mark_discard(&id.to_string(), call.span().start().line, is_cfg)
                })
    }
}

impl<'ast> Visit<'ast> for BodyVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = super::walk::item_attrs(node).unwrap_or(&[]);
        if !attrs_have_cfg_test(attrs) {
            let prev = self.in_cfg;
            self.in_cfg = prev || attrs_have_non_test_cfg(attrs);
            visit::visit_item(self, node);
            self.in_cfg = prev;
        }
    }
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let scfg = self.in_cfg || stmt_has_cfg(stmt);
        match stmt {
            Stmt::Local(l) if matches!(l.pat, Pat::Wild(_)) => {
                self.handle_let_wild(l, scfg);
                if let Some(init) = &l.init {
                    super::walk::walk_expr(&init.expr, |n| {
                        if let super::walk::AstNode::Expr(Expr::Path(ep)) = n
                            && let Some(t) = detect_sans_io(&ep.path, self.aliases)
                        {
                            self.sans_io.push(SansIoFact {
                                target: t,
                                line: ep.path.span().start().line,
                            });
                        }
                    });
                }
            }
            Stmt::Expr(Expr::Call(c), _) if self.handle_sink_call(c, scfg) => {}
            _ => {
                let prev = self.in_cfg;
                self.in_cfg = scfg;
                visit::visit_stmt(self, stmt);
                self.in_cfg = prev;
            }
        }
    }
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(id) = node.path.get_ident()
            && let Some(u) = self.params.get_mut(&id.to_string())
            && u.state != ParamUseState::RealUse
        {
            u.state = if self.in_cfg {
                ParamUseState::CfgGuarded
            } else {
                ParamUseState::RealUse
            };
        }
        if let Some(target) = detect_sans_io(&node.path, self.aliases) {
            self.sans_io.push(SansIoFact {
                target,
                line: node.path.span().start().line,
            });
        }
        visit::visit_expr_path(self, node);
    }
    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(last) = node.path.segments.last()
            && matches!(last.ident.to_string().as_str(), "println" | "eprintln")
        {
            self.sans_io.push(SansIoFact {
                target: format!("{}!", last.ident),
                line: last.ident.span().start().line,
            });
        }
        visit::visit_macro(self, node);
    }
}

fn collect_sans_io_aliases(items: &[Item], out: &mut AliasMap) {
    for item in items {
        if let Item::Mod(m) = item
            && !attrs_have_cfg_test(&m.attrs)
            && let Some((_, inner)) = &m.content
        {
            collect_sans_io_aliases(inner, out);
        } else if let Item::Use(u) = item
            && !attrs_have_cfg_test(&u.attrs)
        {
            let mut leaves = Vec::new();
            walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
            for leaf in leaves
                .into_iter()
                .filter(|l| !l.is_glob && l.alias.as_deref() != Some("_"))
            {
                let refs: Vec<&str> = leaf.segments.iter().map(String::as_str).collect();
                if let Some(canonical) = sans_io_target_for_segments(&refs, true) {
                    let parts: Vec<String> = canonical.split("::").map(str::to_owned).collect();
                    let key = leaf
                        .alias
                        .as_deref()
                        .or_else(|| parts.last().map(String::as_str))
                        .unwrap_or(&canonical);
                    out.insert(key.to_owned(), parts);
                }
            }
        }
    }
}

fn detect_sans_io(path: &syn::Path, aliases: &AliasMap) -> Option<String> {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if let Some(hit) = sans_io_target_for_segments(&refs, false) {
        return Some(hit);
    }
    let (&first, rest) = refs.split_first()?;
    let mut expanded: Vec<&str> = aliases.get(first)?.iter().map(String::as_str).collect();
    expanded.extend_from_slice(rest);
    sans_io_target_for_segments(&expanded, false)
}

fn is_prod_fn_attrs(attrs: &[Attribute]) -> bool {
    !attrs_have_cfg_test(attrs) && !attrs.iter().any(is_test_fn_attr)
}

fn stmt_has_cfg(stmt: &Stmt) -> bool {
    let attrs: &[Attribute] = match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Expr(e, _) => match e {
            Expr::Call(x) => &x.attrs,
            Expr::MethodCall(x) => &x.attrs,
            Expr::Block(x) => &x.attrs,
            Expr::If(x) => &x.attrs,
            Expr::Match(x) => &x.attrs,
            _ => &[],
        },
        Stmt::Macro(m) => &m.attrs,
        Stmt::Item(it) => super::walk::item_attrs(it).unwrap_or(&[]),
    };
    attrs_have_non_test_cfg(attrs)
}

fn is_capability(ty: &Type) -> bool {
    let leaf = type_leaf_ident(ty);
    leaf == "PhantomData" || CAPABILITY_SUFFIXES.iter().any(|s| leaf.ends_with(s))
}

fn type_leaf_ident(ty: &Type) -> String {
    match unwrap_type_refs(ty) {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(String::new, |s| s.ident.to_string()),
        _ => String::new(),
    }
}
