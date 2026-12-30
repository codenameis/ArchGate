mod facade_cqs;
mod pass_through;
mod temporal_chain;

use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{
    FnArg, GenericArgument, ImplItem, Item, PathArguments, ReturnType, Signature, TraitItem, Type,
    TypePath, Visibility,
};

use super::module_facts::walk_use_tree;
use super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::{
    BoundaryWrapperKind, LocalAstSummary, PubApiTypeRef, PubBoundaryWrapperFact,
    PubPassThroughFact, PubTemporalChainFact,
};
use super::walk::{impl_item_attrs, item_attrs, trait_item_attrs};
use facade_cqs::collect_facade_and_mut_queries;
use pass_through::inspect_pass_through;
use temporal_chain::collect_temporal_chains;

const SKIP_TYPE_NAMES: [&str; 28] = [
    "Self", "bool", "char", "str", "usize", "isize", "u8", "u16", "u32", "u64", "u128", "i8",
    "i16", "i32", "i64", "i128", "f32", "f64", "Option", "Result", "Vec", "Box", "Arc", "Rc",
    "Mutex", "RwLock", "RefCell", "Cell",
];

pub(super) fn extract_boundary_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let mut wrapper_seen = BTreeSet::new();
    let mut api_collector = PubApiCollector {
        type_refs: &mut summary.pub_api_type_refs,
        wrappers: &mut summary.pub_boundary_wrappers,
        pass_throughs: &mut summary.pub_pass_throughs,
        temporal_chains: &mut summary.pub_temporal_chains,
        wrapper_seen: &mut wrapper_seen,
    };
    api_collector.visit_items(&ast.items);
    collect_facade_and_mut_queries(
        &ast.items,
        &mut summary.accessor_facades,
        &mut summary.mut_query_methods,
    );
}

struct PubApiCollector<'a> {
    type_refs: &'a mut Vec<PubApiTypeRef>,
    wrappers: &'a mut Vec<PubBoundaryWrapperFact>,
    pass_throughs: &'a mut Vec<PubPassThroughFact>,
    temporal_chains: &'a mut Vec<PubTemporalChainFact>,
    wrapper_seen: &'a mut BTreeSet<(usize, String, BoundaryWrapperKind)>,
}

impl PubApiCollector<'_> {
    fn visit_items(&mut self, items: &[Item]) {
        let pub_types = collect_pub_type_names(items);
        let mod_uses = collect_mod_use_map(items);
        collect_temporal_chains(items, self.temporal_chains);
        let mut scope_cursor = self.type_refs.len();
        for item in items {
            if attrs_have_cfg_test(item_attrs(item).unwrap_or(&[])) {
                continue;
            }
            match item {
                Item::Mod(m) if matches!(m.vis, Visibility::Public(_)) => {
                    if let Some((_, inner)) = &m.content {
                        // Resolve refs added so far in this scope, then advance past child refs
                        // so parent/child `use` bindings never leak across module boundaries.
                        if let Some(slice) = self.type_refs.get_mut(scope_cursor..) {
                            resolve_refs_with_uses(slice, &mod_uses);
                        }
                        self.visit_items(inner);
                        scope_cursor = self.type_refs.len();
                    }
                }
                Item::Fn(f)
                    if matches!(f.vis, Visibility::Public(_))
                        && !f.attrs.iter().any(is_test_fn_attr) =>
                {
                    let name = f.sig.ident.to_string();
                    self.inspect_signature(&f.sig, &name, "fn");
                    inspect_pass_through(&f.sig, &f.block, None, self.pass_throughs);
                }
                Item::Struct(s) if matches!(s.vis, Visibility::Public(_)) => {
                    self.visit_pub_struct(s);
                }
                Item::Enum(en) if matches!(en.vis, Visibility::Public(_)) => {
                    self.visit_pub_enum(en);
                }
                Item::Type(ta) if matches!(ta.vis, Visibility::Public(_)) => {
                    let name = ta.ident.to_string();
                    self.walk_type(&ta.ty, &name, "type_alias", true);
                }
                Item::Trait(tr) if matches!(tr.vis, Visibility::Public(_)) => {
                    self.visit_pub_trait(tr);
                }
                Item::Impl(imp) if imp.trait_.is_none() => {
                    self.visit_inherent_impl(imp, &pub_types);
                }
                _ => {}
            }
        }
        if let Some(slice) = self.type_refs.get_mut(scope_cursor..) {
            resolve_refs_with_uses(slice, &mod_uses);
        }
    }

    fn visit_pub_struct(&mut self, s: &syn::ItemStruct) {
        let sname = s.ident.to_string();
        for field in &s.fields {
            if matches!(field.vis, Visibility::Public(_)) {
                let label = match &field.ident {
                    Some(id) => format!("{sname}.{id}"),
                    None => sname.clone(),
                };
                self.walk_type(&field.ty, &label, "struct_field", true);
            }
        }
    }

    fn visit_pub_enum(&mut self, en: &syn::ItemEnum) {
        let ename = en.ident.to_string();
        let kind = if ename.ends_with("Error") || ename.ends_with("Err") {
            "error_enum_variant"
        } else {
            "enum_variant"
        };
        for variant in &en.variants {
            let label = format!("{ename}::{}", variant.ident);
            for field in &variant.fields {
                self.walk_type(&field.ty, &label, kind, true);
            }
        }
    }

    fn visit_pub_trait(&mut self, tr: &syn::ItemTrait) {
        let tname = tr.ident.to_string();
        for ti in &tr.items {
            if attrs_have_cfg_test(trait_item_attrs(ti).unwrap_or(&[])) {
                continue;
            }
            if let TraitItem::Fn(m) = ti {
                let label = format!("{tname}::{}", m.sig.ident);
                self.inspect_signature(&m.sig, &label, "trait_fn");
            }
        }
    }

    fn visit_inherent_impl(&mut self, imp: &syn::ItemImpl, pub_types: &BTreeSet<String>) {
        let owner = short_type_name(&imp.self_ty);
        if !pub_types.contains(&owner) {
            return;
        }
        for ii in &imp.items {
            if attrs_have_cfg_test(impl_item_attrs(ii).unwrap_or(&[])) {
                continue;
            }
            if let ImplItem::Fn(m) = ii
                && matches!(m.vis, Visibility::Public(_))
                && !m.attrs.iter().any(is_test_fn_attr)
            {
                let label = format!("{owner}::{}", m.sig.ident);
                self.inspect_signature(&m.sig, &label, "method");
                inspect_pass_through(&m.sig, &m.block, Some(&owner), self.pass_throughs);
            }
        }
    }

    fn inspect_signature(&mut self, sig: &Signature, item_name: &str, item_kind: &str) {
        for input in &sig.inputs {
            if let FnArg::Typed(pt) = input {
                self.walk_type(&pt.ty, item_name, item_kind, true);
            }
        }
        if let ReturnType::Type(_, ty) = &sig.output {
            self.walk_type(ty, item_name, item_kind, true);
        }
    }

    fn walk_type(&mut self, ty: &Type, item_name: &str, item_kind: &str, emit_wrappers: bool) {
        match ty {
            Type::Path(tp) => self.walk_type_path(tp, item_name, item_kind, emit_wrappers),
            Type::Reference(tr) => self.walk_type(&tr.elem, item_name, item_kind, emit_wrappers),
            Type::Slice(ts) => self.walk_type(&ts.elem, item_name, item_kind, emit_wrappers),
            Type::Array(ta) => self.walk_type(&ta.elem, item_name, item_kind, emit_wrappers),
            Type::Ptr(tp) => self.walk_type(&tp.elem, item_name, item_kind, emit_wrappers),
            Type::Paren(tp) => self.walk_type(&tp.elem, item_name, item_kind, emit_wrappers),
            Type::Group(tg) => self.walk_type(&tg.elem, item_name, item_kind, emit_wrappers),
            Type::Tuple(tt) => {
                for elem in &tt.elems {
                    self.walk_type(elem, item_name, item_kind, emit_wrappers);
                }
            }
            Type::BareFn(bf) => {
                for arg in &bf.inputs {
                    self.walk_type(&arg.ty, item_name, item_kind, emit_wrappers);
                }
                if let ReturnType::Type(_, ret) = &bf.output {
                    self.walk_type(ret, item_name, item_kind, emit_wrappers);
                }
            }
            Type::TraitObject(to) => self.walk_bounds(&to.bounds, item_name, item_kind),
            Type::ImplTrait(it) => self.walk_bounds(&it.bounds, item_name, item_kind),
            _ => {}
        }
    }

    fn walk_type_path(
        &mut self,
        tp: &TypePath,
        item_name: &str,
        item_kind: &str,
        emit_wrappers: bool,
    ) {
        if emit_wrappers && let Some((kind, detail)) = detect_wrapper_kind(tp) {
            let line = tp.span().start().line;
            if self.wrapper_seen.insert((line, item_name.to_owned(), kind)) {
                self.wrappers.push(PubBoundaryWrapperFact {
                    item_name: item_name.to_owned(),
                    kind,
                    detail,
                    line,
                });
            }
        }
        let segments: Vec<String> = tp
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let skip_single = segments
            .first()
            .is_some_and(|s| segments.len() == 1 && SKIP_TYPE_NAMES.contains(&s.as_str()));
        if !segments.is_empty() && !skip_single {
            self.type_refs.push(PubApiTypeRef {
                item_name: item_name.to_owned(),
                item_kind: item_kind.to_owned(),
                type_segments: segments,
                line: tp.span().start().line,
            });
        }
        for seg in &tp.path.segments {
            match &seg.arguments {
                PathArguments::AngleBracketed(ab) => {
                    for arg in &ab.args {
                        match arg {
                            GenericArgument::Type(inner) => {
                                self.walk_type(inner, item_name, item_kind, emit_wrappers);
                            }
                            GenericArgument::AssocType(assoc) => {
                                self.walk_type(&assoc.ty, item_name, item_kind, emit_wrappers);
                            }
                            _ => {}
                        }
                    }
                }
                PathArguments::Parenthesized(p) => {
                    for arg in &p.inputs {
                        self.walk_type(arg, item_name, item_kind, emit_wrappers);
                    }
                    if let ReturnType::Type(_, ret) = &p.output {
                        self.walk_type(ret, item_name, item_kind, emit_wrappers);
                    }
                }
                PathArguments::None => {}
            }
        }
    }

    fn walk_bounds(
        &mut self,
        bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
        item_name: &str,
        item_kind: &str,
    ) {
        for bound in bounds {
            if let syn::TypeParamBound::Trait(tb) = bound {
                let segments: Vec<String> = tb
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if !segments.is_empty() {
                    self.type_refs.push(PubApiTypeRef {
                        item_name: item_name.to_owned(),
                        item_kind: item_kind.to_owned(),
                        type_segments: segments,
                        line: tb.span().start().line,
                    });
                }
            }
        }
    }
}

fn collect_mod_use_map(items: &[Item]) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for item in items {
        if attrs_have_cfg_test(item_attrs(item).unwrap_or(&[])) {
            continue;
        }
        if let Item::Use(u) = item {
            let mut leaves = Vec::new();
            walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
            for leaf in leaves
                .into_iter()
                .filter(|l| !l.is_glob && l.alias.as_deref() != Some("_") && !l.segments.is_empty())
            {
                let bound = leaf
                    .alias
                    .or_else(|| leaf.segments.last().cloned())
                    .unwrap_or_default();
                if !bound.is_empty() {
                    map.insert(bound, leaf.segments);
                }
            }
        }
    }
    map
}

fn resolve_refs_with_uses(refs: &mut [PubApiTypeRef], uses: &BTreeMap<String, Vec<String>>) {
    for tref in refs {
        if let Some((first, rest)) = tref.type_segments.split_first()
            && let Some(full) = uses.get(first)
        {
            tref.type_segments = full.iter().chain(rest).cloned().collect();
        }
    }
}

fn collect_pub_type_names(items: &[Item]) -> BTreeSet<String> {
    items
        .iter()
        .filter(|it| !attrs_have_cfg_test(item_attrs(it).unwrap_or(&[])))
        .filter_map(|it| match it {
            Item::Struct(s) if matches!(s.vis, Visibility::Public(_)) => Some(s.ident.to_string()),
            Item::Enum(e) if matches!(e.vis, Visibility::Public(_)) => Some(e.ident.to_string()),
            Item::Union(u) if matches!(u.vis, Visibility::Public(_)) => Some(u.ident.to_string()),
            _ => None,
        })
        .collect()
}

fn detect_wrapper_kind(tp: &TypePath) -> Option<(BoundaryWrapperKind, String)> {
    let last = tp.path.segments.last()?;
    let last_name = last.ident.to_string();
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return None;
    };
    let Some(GenericArgument::Type(first_arg)) = ab.args.first() else {
        return None;
    };
    match (last_name.as_str(), first_arg) {
        ("Arc", Type::Path(inner_tp)) => {
            let inner = inner_tp.path.segments.last()?.ident.to_string();
            match inner.as_str() {
                "Mutex" => Some((BoundaryWrapperKind::ArcMutex, "Arc<Mutex<T>>".to_owned())),
                "RwLock" => Some((BoundaryWrapperKind::ArcRwLock, "Arc<RwLock<T>>".to_owned())),
                _ => None,
            }
        }
        ("Box", Type::TraitObject(_)) => Some((
            BoundaryWrapperKind::BoxDynTrait,
            "Box<dyn Trait>".to_owned(),
        )),
        _ => None,
    }
}

fn short_type_name(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Unknown".to_owned(), |s| s.ident.to_string()),
        Type::Reference(tr) => short_type_name(&tr.elem),
        _ => "Anonymous".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::extract_boundary_facts;
    use crate::graph::summary::{BoundaryWrapperKind, LocalAstSummary};

    #[test]
    fn skips_private_mods_private_impls_and_transforming_methods() {
        let src = r"
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
pub fn forward(x: i32, y: &str) -> i32 { inner::forward(x, y) }
pub fn open(path: impl AsRef<Path>) -> i32 { open_inner(path.as_ref()) }
pub fn parse_port(raw: &str) -> Result<u16, std::num::ParseIntError> { raw.parse() }
pub fn trim_input(s: &str) -> &str { s.trim() }
pub fn clone_it(x: &String) -> String { x.clone() }
pub fn transform(x: i32) -> i32 { inner_t(x + 1) }
pub fn multi(x: i32) -> i32 { let y = x; inner_t(y) }
pub type SharedAlias = Arc<Mutex<i32>>;
pub struct Service { pub lock: Arc<RwLock<i32>> }
pub fn shared(s: Arc<Mutex<i32>>) -> Box<dyn Send> { let h = s; Box::new(h) }
mod internal {
    pub fn hidden_wrap(x: i32) -> i32 { inner(x) }
}
struct Cache;
impl Cache {
    pub fn get(r: sqlx::Row) { let _ = r; }
}
pub enum OrderError { Db(sqlx::Error) }
#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    pub fn t_shared(s: Arc<Mutex<i32>>) { let _ = s; }
}
";
        let ast = syn::parse_file(src).unwrap();
        let mut summary = LocalAstSummary::default();
        extract_boundary_facts(&ast, &mut summary);
        let pt: Vec<&str> = summary
            .pub_pass_throughs
            .iter()
            .map(|p| p.fn_name.as_str())
            .collect();
        assert_eq!(pt, vec!["forward"]);
        let w_items: Vec<(&str, BoundaryWrapperKind)> = summary
            .pub_boundary_wrappers
            .iter()
            .map(|w| (w.item_name.as_str(), w.kind))
            .collect();
        assert!(w_items.contains(&("SharedAlias", BoundaryWrapperKind::ArcMutex)));
        assert!(w_items.contains(&("Service.lock", BoundaryWrapperKind::ArcRwLock)));
        assert!(w_items.contains(&("shared", BoundaryWrapperKind::ArcMutex)));
        assert!(w_items.contains(&("shared", BoundaryWrapperKind::BoxDynTrait)));
        assert_eq!(w_items.len(), 4, "{w_items:?}");
        assert!(
            !summary
                .pub_api_type_refs
                .iter()
                .any(|t| t.item_name == "Cache::get")
        );
        assert!(summary.pub_api_type_refs.iter().any(
            |t| t.item_kind == "error_enum_variant" && t.type_segments == vec!["sqlx", "Error"]
        ));
    }

    #[test]
    fn detects_accessor_facade_and_cqs_mut_query_without_false_positives() {
        let src = r"
use std::sync::Arc;
pub struct BloatedHost {
    a: i32, b: i32, c: i32, d: i32, e: i32, f: i32,
    win: Option<Arc<i32>>,
}
impl BloatedHost {
    pub(crate) fn a(&self) -> i32 { self.a }
    pub(crate) fn set_a(&mut self, v: i32) { self.a = v; }
    pub(crate) fn b(&self) -> &i32 { &self.b }
    pub(crate) fn b_mut(&mut self) -> &mut i32 { &mut self.b }
    pub(crate) fn c(&self) -> i32 { self.c }
    pub(crate) fn set_c(&mut self, v: i32) { self.c = v; }
    pub(crate) fn d(&self) -> i32 { self.d }
    pub(crate) fn set_d(&mut self, v: i32) { self.d = v; }
    pub(crate) fn e(&self) -> i32 { self.e }
    pub(crate) fn set_e(&mut self, v: i32) { self.e = v; }
    pub(crate) fn f(&self) -> i32 { self.f }
    pub(crate) fn win_cloned(&self) -> Option<Arc<i32>> { self.win.clone() }
    pub(crate) fn hooks_has_active_animations(&mut self) -> bool {
        self.a > 0
    }
    pub(crate) fn has_ready(&mut self) -> bool {
        if self.a == 0 {
            self.a = 1;
        }
        true
    }
}
pub struct SmallDto { x: i32, y: i32 }
impl SmallDto {
    pub fn x(&self) -> i32 { self.x }
    pub fn set_x(&mut self, v: i32) { self.x = v; }
    pub fn y(&self) -> i32 { self.y }
    pub fn set_y(&mut self, v: i32) { self.y = v; }
}
";
        let ast = syn::parse_file(src).unwrap();
        let mut summary = LocalAstSummary::default();
        extract_boundary_facts(&ast, &mut summary);
        assert_eq!(summary.accessor_facades.len(), 1);
        assert_eq!(summary.accessor_facades[0].struct_name, "BloatedHost");
        assert_eq!(summary.accessor_facades[0].trivial_accessor_count, 12);
        assert_eq!(summary.accessor_facades[0].total_inherent_methods, 14);
        assert_eq!(summary.mut_query_methods.len(), 1);
        assert_eq!(summary.mut_query_methods[0].owner_type, "BloatedHost");
        assert_eq!(
            summary.mut_query_methods[0].fn_name,
            "hooks_has_active_animations"
        );
    }
}
