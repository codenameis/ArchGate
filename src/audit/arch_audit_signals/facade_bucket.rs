use std::collections::{BTreeMap, BTreeSet};

use cargo_metadata::Metadata;
use syn::visit::{self, Visit};
use syn::{Attribute, Block, Expr, Fields, ImplItem, Item, Macro, Member, Type, Visibility};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::workspace::workspace_packages;

use super::super::match_cqs_signals::push_sig;
use super::super::signals::SignalFinding;

const MOCK_PREFIXES: [&str; 4] = ["Mock", "Stub", "Fake", "Noop"];
const IO_DEP_NAMES: [&str; 6] = ["tokio", "ureq", "reqwest", "sqlx", "rusqlite", "axum"];
const SYNC_IO_METHODS: [&str; 4] = ["exists", "is_file", "is_dir", "canonicalize"];
const GOD_BUCKET_FIELD_THRESHOLD: usize = 40;
const GOD_BUCKET_FILE_THRESHOLD: usize = 10;

pub(super) struct ProdAuditFacts<'a> {
    pub(super) traits_seen: &'a mut BTreeMap<String, (String, usize)>,
    pub(super) trait_impls: &'a mut BTreeMap<String, Vec<String>>,
    pub(super) struct_defs: &'a mut BTreeMap<String, StructBucketInfo>,
    pub(super) type_usages: &'a mut BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Copy)]
pub(super) enum ProdFileScope {
    External,
    Workspace,
    PureLib,
}

pub(super) fn inspect_prod_file_audit(
    rel_path: &str,
    ast: &syn::File,
    scope: ProdFileScope,
    facts: &mut ProdAuditFacts<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    if matches!(scope, ProdFileScope::PureLib) {
        check_sans_io_calls(rel_path, ast, findings);
    }
    if !matches!(scope, ProdFileScope::External)
        && (rel_path == "main.rs" || rel_path.ends_with("/main.rs"))
    {
        check_main_mock_usage(rel_path, ast, findings);
    }
    collect_facade_items(
        rel_path,
        &ast.items,
        facts.traits_seen,
        facts.trait_impls,
        facts.struct_defs,
    );
    RefScan(rel_path, facts.type_usages).visit_file(ast);
}

struct IoScan<'a> {
    rel_path: &'a str,
    findings: &'a mut Vec<SignalFinding>,
}

impl<'ast> Visit<'ast> for IoScan<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let is_test = match item {
            Item::Mod(m) => attrs_have_cfg_test(&m.attrs),
            Item::Fn(f) => attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr),
            Item::Impl(i) => attrs_have_cfg_test(&i.attrs),
            _ => false,
        };
        if is_test {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segs: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let matched = matches!(
            refs.as_slice(),
            ["std", "fs" | "net" | "process", ..]
                | ["std", "env", "var" | "var_os", ..]
                | ["ureq", ..]
        );
        if matched {
            let target = refs.join("::");
            push_sig(
                self.findings,
                "ARCH-SANS-IO-002",
                self.rel_path,
                node.path
                    .segments
                    .first()
                    .map_or(1, |s| s.ident.span().start().line),
                target.clone(),
                format!("synchronous I/O or host call `{target}` inside library crate"),
            );
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if SYNC_IO_METHODS.contains(&m.as_str()) && node.args.is_empty() {
            push_sig(
                self.findings,
                "ARCH-SANS-IO-002",
                self.rel_path,
                node.method.span().start().line,
                format!(".{m}()"),
                format!("synchronous filesystem probe `.{m}()` inside library crate"),
            );
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "println" || s.ident == "eprintln")
        {
            let name = mac
                .path
                .segments
                .last()
                .map_or_else(|| "println".to_owned(), |s| s.ident.to_string());
            push_sig(
                self.findings,
                "ARCH-SANS-IO-002",
                self.rel_path,
                mac.path
                    .segments
                    .first()
                    .map_or(1, |s| s.ident.span().start().line),
                format!("{name}!"),
                format!("direct `{name}!` stdout/stderr I/O inside library crate"),
            );
        }
        visit::visit_macro(self, mac);
    }
}

fn check_sans_io_calls(rel_path: &str, ast: &syn::File, findings: &mut Vec<SignalFinding>) {
    IoScan { rel_path, findings }.visit_file(ast);
}

pub(super) struct StructBucketInfo {
    file: String,
    line: usize,
    exposed_fields: usize,
    child_types: Vec<String>,
}

fn check_main_mock_usage(rel_path: &str, ast: &syn::File, findings: &mut Vec<SignalFinding>) {
    struct MockScan<'a> {
        rel_path: &'a str,
        findings: &'a mut Vec<SignalFinding>,
    }
    impl<'ast> Visit<'ast> for MockScan<'_> {
        fn visit_item(&mut self, item: &'ast Item) {
            let is_test = match item {
                Item::Mod(m) => attrs_have_cfg_test(&m.attrs),
                Item::Fn(f) => attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr),
                Item::Impl(i) => attrs_have_cfg_test(&i.attrs),
                _ => false,
            };
            if is_test {
                return;
            }
            visit::visit_item(self, item);
        }

        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(seg) = node
                .path
                .segments
                .iter()
                .find(|s| is_mock_name(&s.ident.to_string()))
            {
                let name = seg.ident.to_string();
                push_sig(
                    self.findings,
                    "SIG-FACADE-001",
                    self.rel_path,
                    seg.ident.span().start().line,
                    name.clone(),
                    format!(
                        "binary entrypoint instantiates `{name}` instead of a real backend implementation"
                    ),
                );
            }
            visit::visit_expr_path(self, node);
        }
    }
    MockScan { rel_path, findings }.visit_file(ast);
}

struct RefScan<'a>(&'a str, &'a mut BTreeMap<String, BTreeSet<String>>);

impl<'ast> Visit<'ast> for RefScan<'_> {
    fn visit_path_segment(&mut self, node: &'ast syn::PathSegment) {
        let name = node.ident.to_string();
        if name.chars().next().is_some_and(char::is_uppercase) {
            self.1.entry(name).or_default().insert(self.0.to_owned());
        }
        visit::visit_path_segment(self, node);
    }
}

fn collect_facade_items(
    rel_path: &str,
    items: &[Item],
    traits_seen: &mut BTreeMap<String, (String, usize)>,
    trait_impls: &mut BTreeMap<String, Vec<String>>,
    struct_defs: &mut BTreeMap<String, StructBucketInfo>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_facade_items(rel_path, inner, traits_seen, trait_impls, struct_defs);
                }
            }
            Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
                if matches!(tr.vis, Visibility::Public(_)) {
                    traits_seen.insert(
                        tr.ident.to_string(),
                        (rel_path.to_owned(), tr.ident.span().start().line),
                    );
                }
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                record_trait_impl(imp, trait_impls);
            }
            Item::Struct(st) if !attrs_have_cfg_test(&st.attrs) => {
                record_struct_bucket(rel_path, st, struct_defs);
            }
            _ => {}
        }
    }
}

fn record_trait_impl(imp: &syn::ItemImpl, trait_impls: &mut BTreeMap<String, Vec<String>>) {
    if let Some((_, tpath, _)) = &imp.trait_
        && let Some(tname) = tpath.segments.last().map(|s| s.ident.to_string())
    {
        let self_name = type_leaf_name(&imp.self_ty);
        trait_impls.entry(tname).or_default().push(self_name);
    }
}

fn record_struct_bucket(
    rel_path: &str,
    st: &syn::ItemStruct,
    struct_defs: &mut BTreeMap<String, StructBucketInfo>,
) {
    let Fields::Named(named) = &st.fields else {
        return;
    };
    let mut exposed = 0_usize;
    let mut children = Vec::new();
    for f in &named.named {
        if matches!(f.vis, Visibility::Inherited) {
            continue;
        }
        exposed += 1;
        let ty_name = type_leaf_name(&f.ty);
        if !ty_name.is_empty() {
            children.push(ty_name);
        }
    }
    struct_defs.insert(
        st.ident.to_string(),
        StructBucketInfo {
            file: rel_path.to_owned(),
            line: st.ident.span().start().line,
            exposed_fields: exposed,
            child_types: children,
        },
    );
}

pub(super) fn emit_facade_trait_signals(
    traits_seen: &BTreeMap<String, (String, usize)>,
    trait_impls: &BTreeMap<String, Vec<String>>,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    for (trait_name, (file, line)) in traits_seen {
        if scope_files.is_some_and(|s| !s.contains(file)) {
            continue;
        }
        let Some(impls) = trait_impls.get(trait_name) else {
            continue;
        };
        if !impls.is_empty() && impls.iter().all(|ty| is_mock_name(ty)) {
            push_sig(
                findings,
                "SIG-FACADE-001",
                file,
                *line,
                format!("mock_only_trait:{trait_name}"),
                format!(
                    "public trait `{trait_name}` has only mock/stub impl(s) ({}) across the workspace",
                    impls.join(", ")
                ),
            );
        }
    }
}

pub(super) fn emit_god_bucket_signals(
    struct_defs: &BTreeMap<String, StructBucketInfo>,
    type_usages: &BTreeMap<String, BTreeSet<String>>,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    for (name, info) in struct_defs {
        if scope_files.is_some_and(|s| !s.contains(&info.file)) {
            continue;
        }
        let mut total = info.exposed_fields;
        let mut seen = BTreeSet::from([name.as_str()]);
        for child in &info.child_types {
            if seen.insert(child.as_str())
                && let Some(cinfo) = struct_defs.get(child)
            {
                total += cinfo.exposed_fields;
                for grand in &cinfo.child_types {
                    if seen.insert(grand.as_str())
                        && let Some(ginfo) = struct_defs.get(grand)
                    {
                        total += ginfo.exposed_fields;
                    }
                }
            }
        }
        let file_count = type_usages.get(name).map_or(0, BTreeSet::len);
        if total > GOD_BUCKET_FIELD_THRESHOLD && file_count >= GOD_BUCKET_FILE_THRESHOLD {
            push_sig(
                findings,
                "COH-GOD-BUCKET-005",
                &info.file,
                info.line,
                format!("{name}:{total}fields/{file_count}files"),
                format!(
                    "struct `{name}` exposes {total} transitive `pub`/`pub(crate)` fields across sub-buckets used in {file_count} files (god-struct evasion)"
                ),
            );
        }
    }
}

pub(super) fn is_io_dep(name: &str) -> bool {
    IO_DEP_NAMES.contains(&name)
}

fn is_mock_name(name: &str) -> bool {
    MOCK_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn type_leaf_name(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(String::new, |s| s.ident.to_string()),
        Type::Reference(r) => type_leaf_name(&r.elem),
        Type::Paren(p) => type_leaf_name(&p.elem),
        Type::Group(g) => type_leaf_name(&g.elem),
        _ => String::new(),
    }
}

const GOD_STRUCT_MUT_METHODS_THRESHOLD: usize = 30;
const GOD_STRUCT_FIELD_THRESHOLD: usize = 10;
const LARGE_CRATE_FILE_THRESHOLD: usize = 5;
const OMNIBUS_TYPES_MIN_COUNT: usize = 5;
const TRANSFER_STRUCT_SUFFIXES: [&str; 9] = [
    "Input", "Ctx", "Context", "Bundle", "Report", "Options", "Config", "Args", "Facts",
];
const DTO_DERIVES: [&str; 5] = ["Serialize", "Deserialize", "Parser", "Args", "Subcommand"];
const RAW_COLLECTION_TYPES: [&str; 6] = [
    "HashMap", "BTreeMap", "HashSet", "BTreeSet", "Vec", "VecDeque",
];
const STDLIB_MUT_METHODS: &str =
    "push pop insert remove clear retain extend append drain truncate swap_remove entry";

#[derive(Clone, Copy, PartialEq, Eq)]
enum StructKind {
    Domain,
    Dto,
    Transparent,
}

struct StructSmellFact {
    file: String,
    line: usize,
    in_scope: bool,
    kind: StructKind,
    named_field_count: usize,
    mut_self_methods: usize,
    field_names: BTreeSet<String>,
    method_writes: Vec<BTreeSet<String>>,
}

struct EncapLeakHit {
    crate_key: String,
    file: String,
    line: usize,
    in_scope: bool,
    struct_name: String,
    field_name: String,
    type_label: String,
}

#[derive(Default)]
pub(super) struct StructSmellCollector {
    crate_prod_files: BTreeMap<String, usize>,
    struct_facts: BTreeMap<(String, String), StructSmellFact>,
    encap_leaks: Vec<EncapLeakHit>,
    crate_type_counts: BTreeMap<String, (usize, usize)>,
}

impl StructSmellCollector {
    pub(super) fn visit_file(&mut self, rel_path: &str, ast: &syn::File, in_scope: bool) {
        if attrs_have_cfg_test(&ast.attrs) {
            return;
        }
        let crate_key = rel_path
            .split_once("/src/")
            .map_or_else(String::new, |(p, _)| p.to_owned());
        *self.crate_prod_files.entry(crate_key.clone()).or_insert(0) += 1;
        self.visit_items(&crate_key, rel_path, &ast.items, in_scope);
    }

    fn visit_items(&mut self, crate_key: &str, rel_path: &str, items: &[Item], in_scope: bool) {
        for item in items {
            match item {
                Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                    if let Some((_, inner)) = &m.content {
                        self.visit_items(crate_key, rel_path, inner, in_scope);
                    }
                }
                Item::Enum(e)
                    if !attrs_have_cfg_test(&e.attrs) && matches!(e.vis, Visibility::Public(_)) =>
                {
                    self.crate_type_counts
                        .entry(crate_key.to_owned())
                        .or_default()
                        .0 += 1;
                }
                Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                    self.record_struct(crate_key, rel_path, s, in_scope);
                }
                Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                    self.record_inherent_impl(crate_key, imp);
                }
                _ => {}
            }
        }
    }

    fn record_struct(
        &mut self,
        crate_key: &str,
        rel_path: &str,
        s: &syn::ItemStruct,
        in_scope: bool,
    ) {
        if matches!(s.vis, Visibility::Public(_)) {
            self.crate_type_counts
                .entry(crate_key.to_owned())
                .or_default()
                .0 += 1;
        }
        let kind = classify_struct_kind(&s.attrs);
        let field_names: BTreeSet<String> = match &s.fields {
            Fields::Named(n) => n
                .named
                .iter()
                .filter_map(|f| f.ident.as_ref().map(ToString::to_string))
                .collect(),
            _ => BTreeSet::new(),
        };
        let sname = s.ident.to_string();
        let is_transfer_struct = TRANSFER_STRUCT_SUFFIXES
            .iter()
            .any(|suf| sname.ends_with(suf));
        if kind != StructKind::Dto
            && !is_transfer_struct
            && let Fields::Named(named) = &s.fields
        {
            for field in &named.named {
                let is_pub_crate = matches!(
                    &field.vis,
                    Visibility::Restricted(r) if r.path.is_ident("crate")
                );
                if is_pub_crate
                    && !matches!(&field.ty, Type::Reference(_))
                    && let Some(id) = &field.ident
                    && let Some(type_label) =
                        leaked_collection_or_flag_label(&id.to_string(), &field.ty)
                {
                    self.encap_leaks.push(EncapLeakHit {
                        crate_key: crate_key.to_owned(),
                        file: rel_path.to_owned(),
                        line: id.span().start().line,
                        in_scope,
                        struct_name: sname.clone(),
                        field_name: id.to_string(),
                        type_label,
                    });
                }
            }
        }
        self.struct_facts
            .entry((crate_key.to_owned(), sname))
            .or_insert_with(|| StructSmellFact {
                file: rel_path.to_owned(),
                line: s.ident.span().start().line,
                in_scope,
                kind,
                named_field_count: field_names.len(),
                mut_self_methods: 0,
                field_names,
                method_writes: Vec::new(),
            });
    }

    fn record_inherent_impl(&mut self, crate_key: &str, imp: &syn::ItemImpl) {
        let owner = type_leaf_name(&imp.self_ty);
        for ii in &imp.items {
            let ImplItem::Fn(f) = ii else { continue };
            if attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr) {
                continue;
            }
            self.crate_type_counts
                .entry(crate_key.to_owned())
                .or_default()
                .1 += 1;
            if let Some(rec) = f.sig.receiver()
                && rec.reference.is_some()
                && rec.mutability.is_some()
                && let Some(sf) = self
                    .struct_facts
                    .get_mut(&(crate_key.to_owned(), owner.clone()))
            {
                sf.mut_self_methods += 1;
                let written = collect_written_fields(&f.block, &sf.field_names);
                if !written.is_empty() {
                    sf.method_writes.push(written);
                }
            }
        }
    }

    pub(super) fn finish(
        self,
        metadata: &Metadata,
        scope_files: Option<&BTreeSet<String>>,
        findings: &mut Vec<SignalFinding>,
    ) {
        for ((_, name), fact) in &self.struct_facts {
            if !fact.in_scope || fact.kind == StructKind::Transparent {
                continue;
            }
            let clusters = count_disjoint_write_clusters(&fact.method_writes);
            let too_many_mut = fact.mut_self_methods >= GOD_STRUCT_MUT_METHODS_THRESHOLD;
            let bloated = fact.kind == StructKind::Domain
                && fact.named_field_count >= GOD_STRUCT_FIELD_THRESHOLD
                && clusters >= 2;
            if too_many_mut || bloated {
                push_sig(
                    findings,
                    "SIG-GOD-STRUCT-001",
                    &fact.file,
                    fact.line,
                    format!(
                        "{name}:{}f/{}m",
                        fact.named_field_count, fact.mut_self_methods
                    ),
                    format!(
                        "god struct `{name}` ({} named fields, {} `&mut self` methods, {clusters} disjoint write clusters); split into cohesive <= 7-field sub-structs",
                        fact.named_field_count, fact.mut_self_methods
                    ),
                );
            }
        }
        for leak in &self.encap_leaks {
            if !leak.in_scope {
                continue;
            }
            let files = self
                .crate_prod_files
                .get(&leak.crate_key)
                .copied()
                .unwrap_or(0);
            if files > LARGE_CRATE_FILE_THRESHOLD {
                push_sig(
                    findings,
                    "SIG-ENCAP-LEAK-001",
                    &leak.file,
                    leak.line,
                    format!("{}.{}", leak.struct_name, leak.field_name),
                    format!(
                        "`pub(crate)` field `{}.{}` exposes raw `{}` inside {files}-file crate; encapsulate behind domain methods",
                        leak.struct_name, leak.field_name, leak.type_label
                    ),
                );
            }
        }
        let root_path = metadata.workspace_root.as_std_path();
        for pkg in workspace_packages(metadata) {
            let name = pkg.name.as_str();
            if !name.ends_with("-types") && !name.ends_with("_types") {
                continue;
            }
            let pkg_dir = pkg
                .manifest_path
                .as_std_path()
                .parent()
                .unwrap_or(root_path);
            let rel_dir = pkg_dir
                .strip_prefix(root_path)
                .ok()
                .map_or_else(String::new, |p| p.to_string_lossy().replace('\\', "/"));
            let lib_rel = if rel_dir.is_empty() {
                "src/lib.rs".to_owned()
            } else {
                format!("{rel_dir}/src/lib.rs")
            };
            if scope_files.is_some_and(|s| !s.contains(&lib_rel)) {
                continue;
            }
            let (pub_types, methods) = self
                .crate_type_counts
                .get(&rel_dir)
                .copied()
                .unwrap_or((0, 0));
            if pub_types >= OMNIBUS_TYPES_MIN_COUNT && methods == 0 {
                push_sig(
                    findings,
                    "SIG-OMNIBUS-TYPES-CRATE-001",
                    &lib_rel,
                    1,
                    format!("{name}:{pub_types}types"),
                    format!(
                        "omnibus shared-types crate `{name}` dumps {pub_types} `pub` structs/enums with 0 inherent domain methods; split by consumer domain boundary"
                    ),
                );
            }
        }
    }
}

fn classify_struct_kind(attrs: &[Attribute]) -> StructKind {
    if attrs.iter().any(|a| {
        a.path().is_ident("repr")
            && a.meta
                .require_list()
                .is_ok_and(|l| l.tokens.to_string().contains("transparent"))
    }) {
        StructKind::Transparent
    } else if attrs.iter().any(|a| {
        a.path().is_ident("derive")
            && a.meta.require_list().is_ok_and(|l| {
                let txt = l.tokens.to_string();
                DTO_DERIVES.iter().any(|d| txt.contains(d))
            })
    }) {
        StructKind::Dto
    } else {
        StructKind::Domain
    }
}

fn leaked_collection_or_flag_label(field_name: &str, ty: &Type) -> Option<String> {
    let leaf = type_leaf_name(ty);
    if RAW_COLLECTION_TYPES.contains(&leaf.as_str()) {
        return Some(leaf);
    }
    let is_flag = leaf.ends_with("Flags")
        || leaf.ends_with("Mask")
        || ((field_name.ends_with("_flags") || field_name.ends_with("_mask"))
            && matches!(
                leaf.as_str(),
                "u8" | "u16" | "u32" | "u64" | "u128" | "usize"
            ));
    is_flag.then_some(leaf)
}

fn collect_written_fields(block: &Block, owner_fields: &BTreeSet<String>) -> BTreeSet<String> {
    struct WriteScan<'a> {
        owner_fields: &'a BTreeSet<String>,
        written: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for WriteScan<'_> {
        fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
            if let Some(f) = self_field_name(&node.left)
                && self.owner_fields.contains(&f)
            {
                self.written.insert(f);
            }
            visit::visit_expr_assign(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let m = node.method.to_string();
            if STDLIB_MUT_METHODS.split(' ').any(|k| k == m)
                && let Some(f) = self_field_name(&node.receiver)
                && self.owner_fields.contains(&f)
            {
                self.written.insert(f);
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut scan = WriteScan {
        owner_fields,
        written: BTreeSet::new(),
    };
    scan.visit_block(block);
    scan.written
}

fn self_field_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(ef) => {
            if matches!(ef.base.as_ref(), Expr::Path(p) if p.path.is_ident("self")) {
                match &ef.member {
                    Member::Named(id) => Some(id.to_string()),
                    Member::Unnamed(_) => None,
                }
            } else {
                self_field_name(&ef.base)
            }
        }
        Expr::Paren(p) => self_field_name(&p.expr),
        Expr::Group(g) => self_field_name(&g.expr),
        _ => None,
    }
}

fn count_disjoint_write_clusters(method_writes: &[BTreeSet<String>]) -> usize {
    let mut clusters: Vec<BTreeSet<String>> = Vec::new();
    for writes in method_writes {
        if writes.is_empty() {
            continue;
        }
        let mut merged = writes.clone();
        let mut remaining = Vec::with_capacity(clusters.len());
        for existing in clusters {
            if existing.is_disjoint(&merged) {
                remaining.push(existing);
            } else {
                merged.extend(existing);
            }
        }
        remaining.push(merged);
        clusters = remaining;
    }
    clusters.len()
}
