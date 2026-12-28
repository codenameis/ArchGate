use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Block, Expr, Fields, File, ImplItem, Item, ReturnType, Type, Visibility};

use crate::graph::{WorkspaceGraph, rules::attrs_have_cfg_test};
use crate::scip::{ReceiverAccess, ScipDocument, ScipIndex, ScipSymbolKey};

const STDLIB_MUT_METHODS: [&str; 32] = [
    "push",
    "pop",
    "insert",
    "remove",
    "clear",
    "retain",
    "extend",
    "append",
    "drain",
    "truncate",
    "swap_remove",
    "entry",
    "as_mut",
    "take",
    "replace",
    "get_or_insert",
    "get_or_insert_with",
    "get_or_insert_default",
    "reserve",
    "reserve_exact",
    "resize",
    "shrink_to_fit",
    "set",
    "swap",
    "sort",
    "sort_by",
    "sort_unstable",
    "dedup",
    "splice",
    "split_off",
    "fill",
    "copy_from_slice",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WritePartition {
    pub fns: Vec<String>,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WritePartitionPattern {
    SplitIndependentStructs,
    ExtractSubstructBorrowFields,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh001Finding {
    pub file: String,
    pub line: usize,
    pub struct_name: String,
    pub partitions: Vec<WritePartition>,
    pub shared_readonly: Vec<String>,
    pub pattern: WritePartitionPattern,
}

pub(super) struct MutMethodEffects {
    pub(super) writes: BTreeSet<String>,
    pub(super) reads: BTreeSet<String>,
    pub(super) calls_self_mut: Vec<String>,
}

pub(super) struct StructWriteFacts {
    pub(super) file: String,
    pub(super) line: usize,
    pub(super) struct_name: String,
    pub(super) all_fields: BTreeSet<String>,
    pub(super) methods: BTreeMap<String, MutMethodEffects>,
}

struct StructDefInfo {
    line: usize,
    all_fields: BTreeSet<String>,
}

pub(super) struct WritePartitionIndex<'a> {
    crate_mut_methods: BTreeSet<String>,
    doc_map: BTreeMap<&'a str, &'a ScipDocument>,
    receiver_access: BTreeMap<&'a ScipSymbolKey, ReceiverAccess>,
}

impl<'a> WritePartitionIndex<'a> {
    pub(super) fn new(graph: &WorkspaceGraph, scip: Option<&'a ScipIndex>) -> Self {
        let crate_mut_methods = collect_crate_mut_methods(graph);
        let mut doc_map = BTreeMap::new();
        let mut receiver_access = BTreeMap::new();
        if let Some(idx) = scip {
            for doc in &idx.documents {
                doc_map.insert(doc.relative_path.as_str(), doc);
                for sym in &doc.symbols {
                    if let Some(acc) = sym.receiver_access {
                        receiver_access.insert(&sym.key, acc);
                    }
                }
            }
            for sym in &idx.external_symbols {
                if let Some(acc) = sym.receiver_access {
                    receiver_access.insert(&sym.key, acc);
                }
            }
        }
        Self {
            crate_mut_methods,
            doc_map,
            receiver_access,
        }
    }
}

pub(super) fn collect_file_write_facts(
    rel_path: &str,
    ast: &File,
    idx: &WritePartitionIndex<'_>,
) -> Vec<StructWriteFacts> {
    let scip_doc = idx.doc_map.get(rel_path).copied();
    let mut out = Vec::new();
    collect_items_facts(rel_path, &ast.items, idx, scip_doc, &mut out);
    out
}

fn collect_crate_mut_methods(graph: &WorkspaceGraph) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for analyzed in graph.files.values() {
        for tms in &analyzed.summary.type_mut_summaries {
            set.extend(tms.mut_self_methods.iter().cloned());
        }
    }
    set
}

fn collect_items_facts(
    rel_path: &str,
    items: &[Item],
    idx: &WritePartitionIndex<'_>,
    scip_doc: Option<&ScipDocument>,
    out: &mut Vec<StructWriteFacts>,
) {
    let mut structs: BTreeMap<String, StructDefInfo> = BTreeMap::new();
    let mut impl_groups: BTreeMap<String, Vec<&syn::ItemImpl>> = BTreeMap::new();

    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_items_facts(rel_path, inner, idx, scip_doc, out);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                collect_struct_def_info(s, &mut structs);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                if let Some(name) = impl_type_name(&imp.self_ty) {
                    impl_groups.entry(name).or_default().push(imp);
                }
            }
            _ => {}
        }
    }

    for (struct_name, def_info) in structs {
        let Some(impls) = impl_groups.get(&struct_name) else {
            continue;
        };
        let methods = collect_struct_methods(&struct_name, &def_info, impls, idx, scip_doc);
        if methods.len() >= 2 {
            out.push(StructWriteFacts {
                file: rel_path.to_owned(),
                line: def_info.line,
                struct_name,
                all_fields: def_info.all_fields,
                methods,
            });
        }
    }
}

fn collect_struct_def_info(s: &syn::ItemStruct, structs: &mut BTreeMap<String, StructDefInfo>) {
    let Fields::Named(named) = &s.fields else {
        return;
    };
    let mut priv_f = BTreeSet::new();
    let mut all_f = BTreeSet::new();
    for field in &named.named {
        if let Some(id) = &field.ident {
            let name = id.to_string();
            all_f.insert(name.clone());
            if !matches!(field.vis, Visibility::Public(_)) {
                priv_f.insert(name);
            }
        }
    }
    if !priv_f.is_empty() {
        structs.insert(
            s.ident.to_string(),
            StructDefInfo {
                line: s.ident.span().start().line,
                all_fields: all_f,
            },
        );
    }
}

fn collect_struct_methods(
    struct_name: &str,
    def_info: &StructDefInfo,
    impls: &[&syn::ItemImpl],
    idx: &WritePartitionIndex<'_>,
    scip_doc: Option<&ScipDocument>,
) -> BTreeMap<String, MutMethodEffects> {
    let mut methods = BTreeMap::new();
    for imp in impls {
        for ii in &imp.items {
            let ImplItem::Fn(f) = ii else { continue };
            let Some(rec) = f.sig.receiver() else {
                continue;
            };
            if rec.mutability.is_none()
                || is_simple_setter_or_builder(&f.sig, &f.block, struct_name)
            {
                continue;
            }
            let eff = collect_method_effects(&f.block, def_info, idx, scip_doc);
            methods.insert(f.sig.ident.to_string(), eff);
        }
    }
    methods
}

fn collect_method_effects(
    block: &Block,
    def_info: &StructDefInfo,
    idx: &WritePartitionIndex<'_>,
    scip_doc: Option<&ScipDocument>,
) -> MutMethodEffects {
    let mut visitor = MethodEffectVisitor {
        all_fields: &def_info.all_fields,
        idx,
        scip_doc,
        writes: BTreeSet::new(),
        reads: BTreeSet::new(),
        calls_self_mut: Vec::new(),
    };
    visitor.visit_block(block);
    for w in &visitor.writes {
        visitor.reads.remove(w);
    }
    MutMethodEffects {
        writes: visitor.writes,
        reads: visitor.reads,
        calls_self_mut: visitor.calls_self_mut,
    }
}

struct MethodEffectVisitor<'a> {
    all_fields: &'a BTreeSet<String>,
    idx: &'a WritePartitionIndex<'a>,
    scip_doc: Option<&'a ScipDocument>,
    writes: BTreeSet<String>,
    reads: BTreeSet<String>,
    calls_self_mut: Vec<String>,
}

impl<'ast> Visit<'ast> for MethodEffectVisitor<'_> {
    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Assign(a) => {
                if let Some(field) = self.named_self_field(&a.left) {
                    self.writes.insert(field);
                }
                visit::visit_expr(self, &a.right);
                return;
            }
            Expr::Binary(b) if is_compound_assign(b.op) => {
                if let Some(field) = self.named_self_field(&b.left) {
                    self.writes.insert(field);
                }
                visit::visit_expr(self, &b.right);
                return;
            }
            Expr::Reference(r) if r.mutability.is_some() => {
                if let Some(field) = self.named_self_field(&r.expr) {
                    self.writes.insert(field);
                    return;
                }
            }
            Expr::MethodCall(mc) => {
                if is_bare_self(&mc.receiver) {
                    self.calls_self_mut.push(mc.method.to_string());
                } else if let Some(field) = self.named_self_field(&mc.receiver) {
                    let method_name = mc.method.to_string();
                    let call_line = mc.method.span().start().line;
                    if self.is_mutating_method_call(call_line, &method_name) {
                        self.writes.insert(field);
                    } else {
                        self.reads.insert(field);
                    }
                    for arg in &mc.args {
                        visit::visit_expr(self, arg);
                    }
                    return;
                }
            }
            Expr::Field(ef) => {
                if is_bare_self(&ef.base)
                    && let syn::Member::Named(id) = &ef.member
                {
                    let name = id.to_string();
                    if self.all_fields.contains(&name) {
                        self.reads.insert(name);
                    }
                }
            }
            _ => {}
        }
        visit::visit_expr(self, node);
    }
}

impl MethodEffectVisitor<'_> {
    fn named_self_field(&self, expr: &Expr) -> Option<String> {
        let name = extract_self_field(expr)?;
        self.all_fields.contains(&name).then_some(name)
    }

    fn is_mutating_method_call(&self, call_line: usize, method_name: &str) -> bool {
        if let Some(access) =
            lookup_scip_receiver_access(self.idx, self.scip_doc, call_line, method_name)
        {
            return matches!(
                access,
                ReceiverAccess::Write | ReceiverAccess::ConsumingWrite
            );
        }
        STDLIB_MUT_METHODS.contains(&method_name)
            || self.idx.crate_mut_methods.contains(method_name)
    }
}

fn lookup_scip_receiver_access(
    idx: &WritePartitionIndex<'_>,
    doc: Option<&ScipDocument>,
    call_line: usize,
    method_name: &str,
) -> Option<ReceiverAccess> {
    let scip_doc = doc?;
    let matched_sym = scip_doc.occurrences.iter().find(|occ| {
        !occ.is_definition()
            && occ
                .range
                .is_some_and(|r| r.start_line <= call_line && r.end_line >= call_line)
            && symbol_matches_method(&occ.symbol, method_name)
    })?;
    idx.receiver_access.get(&matched_sym.symbol).copied()
}

fn symbol_matches_method(key: &ScipSymbolKey, method_name: &str) -> bool {
    let raw = match key {
        ScipSymbolKey::Global(s) | ScipSymbolKey::Local { symbol: s, .. } => s.as_str(),
    };
    raw.contains(&format!("{method_name}()")) || raw.contains(&format!("#{method_name}."))
}

fn is_bare_self(expr: &Expr) -> bool {
    matches!(expr, Expr::Path(p) if p.path.is_ident("self"))
}

fn extract_self_field(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(ef) => {
            if is_bare_self(&ef.base)
                && let syn::Member::Named(id) = &ef.member
            {
                return Some(id.to_string());
            }
            extract_self_field(&ef.base)
        }
        Expr::Index(ei) => extract_self_field(&ei.expr),
        Expr::Paren(ep) => extract_self_field(&ep.expr),
        Expr::Unary(eu) => extract_self_field(&eu.expr),
        _ => None,
    }
}

const fn is_compound_assign(op: syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

fn impl_type_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn is_simple_setter_or_builder(sig: &syn::Signature, block: &Block, struct_name: &str) -> bool {
    let returns_self = match &sig.output {
        ReturnType::Default => false,
        ReturnType::Type(_, ty) => returns_self_type(ty, struct_name),
    };
    if returns_self && block.stmts.len() <= 2 {
        return block.stmts.last().is_some_and(|st| match st {
            syn::Stmt::Expr(Expr::Return(ret), _) => ret.expr.as_deref().is_some_and(is_bare_self),
            syn::Stmt::Expr(e, None) => is_bare_self(e),
            _ => false,
        });
    }
    if block.stmts.len() == 1
        && let Some(syn::Stmt::Expr(Expr::Assign(a), _)) = block.stmts.first()
    {
        return extract_self_field(&a.left).is_some();
    }
    false
}

fn returns_self_type(ty: &Type, struct_name: &str) -> bool {
    match ty {
        Type::Reference(tr) => returns_self_type(&tr.elem, struct_name),
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "Self" || s.ident == struct_name),
        _ => false,
    }
}
