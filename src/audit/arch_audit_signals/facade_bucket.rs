use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Fields, Item, Macro, Type, Visibility};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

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
                if let Some((_, tpath, _)) = &imp.trait_
                    && let Some(tname) = tpath.segments.last().map(|s| s.ident.to_string())
                {
                    let self_name = type_leaf_name(&imp.self_ty);
                    trait_impls.entry(tname).or_default().push(self_name);
                }
            }
            Item::Struct(st) if !attrs_have_cfg_test(&st.attrs) => {
                if let Fields::Named(named) = &st.fields {
                    let mut exposed = 0_usize;
                    let mut children = Vec::new();
                    for f in &named.named {
                        if !matches!(f.vis, Visibility::Inherited) {
                            exposed += 1;
                            let ty_name = type_leaf_name(&f.ty);
                            if !ty_name.is_empty() {
                                children.push(ty_name);
                            }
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
            }
            _ => {}
        }
    }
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
        _ => String::new(),
    }
}
