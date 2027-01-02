use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use cargo_metadata::{Metadata, TargetKind};
use walkdir::WalkDir;

use crate::graph::{AnalyzedFile, ModDecl, WorkspaceGraph};
use crate::policy::FileRole;
use crate::scip::ScipSymbolLookup;
use crate::workspace::{
    WorkspaceError, WorkspacePaths, path_to_slash_string, strip_windows_verbatim_prefix,
    workspace_packages,
};

use super::hygiene::HygieneFinding;
use super::mod_index::WorkspaceModIndex;

pub(super) struct V61HygieneCtx<'a> {
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) metadata: &'a Metadata,
    pub(super) mod_idx: &'a WorkspaceModIndex<'a>,
    pub(super) scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
}

pub(super) fn append_v61_hygiene(
    paths: &WorkspacePaths,
    ctx: &V61HygieneCtx<'_>,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), WorkspaceError> {
    let known_crates = collect_known_crates(ctx.metadata);
    for (rel_path, analyzed) in &ctx.graph.files {
        if analyzed.role != FileRole::Prod || ctx.scope_files.is_some_and(|s| !s.contains(rel_path))
        {
            continue;
        }
        append_file_v61_hygiene(
            &FileHygieneInput {
                rel_path,
                analyzed,
                known_crates: &known_crates,
                mod_idx: ctx.mod_idx,
                scip_lookup: ctx.scip_lookup,
            },
            findings,
        );
    }
    if ctx.scope_files.is_none() {
        append_harness_orphans(paths, findings)?;
    }
    append_duplicate_target_mods(paths, ctx, findings);
    append_over_slice_hygiene(paths, ctx, findings);
    append_topdown_layout_hygiene(paths, ctx, findings);
    Ok(())
}

struct FileHygieneInput<'a> {
    rel_path: &'a str,
    analyzed: &'a AnalyzedFile,
    known_crates: &'a BTreeSet<String>,
    mod_idx: &'a WorkspaceModIndex<'a>,
    scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
}

fn append_file_v61_hygiene(input: &FileHygieneInput<'_>, findings: &mut Vec<HygieneFinding>) {
    let FileHygieneInput {
        rel_path,
        analyzed,
        known_crates,
        mod_idx,
        scip_lookup,
    } = *input;
    for imp in &analyzed.summary.test_only_imports {
        let msg = if imp.is_late_use {
            format!(
                "top-level `use` `{}` placed after non-`use` item",
                imp.symbol
            )
        } else {
            format!(
                "production import `{}` has 0 prod refs and >=1 test ref",
                imp.symbol
            )
        };
        findings.push(simple_hyg(
            "HYG-TEST-ONLY-IMPORT-001",
            rel_path,
            imp.line,
            imp.symbol.clone(),
            Some(!imp.is_late_use),
            msg,
        ));
    }
    for f in &analyzed.summary.prod_fns {
        let fn_label = f
            .owner_type
            .as_ref()
            .map_or_else(|| f.name.clone(), |o| format!("{o}::{}", f.name));
        for p in &f.unused_underscore_params {
            findings.push(simple_hyg(
                "HYG-UNUSED-PRIV-PARAM-001",
                rel_path,
                p.line,
                format!("{fn_label}::{}", p.name),
                None,
                format!(
                    "unused `_`-prefixed parameter `{}` in non-public `{fn_label}`",
                    p.name
                ),
            ));
        }
    }
    for u in &analyzed.summary.underscore_uses {
        let non_trait = if u.segments.len() == 1 {
            u.segments.first().is_some_and(|n| known_crates.contains(n))
        } else if let Some(is_trait) = mod_idx.classify_internal_is_trait(rel_path, &u.segments) {
            !is_trait
        } else if let Some(lookup) = scip_lookup {
            let leaf = u.segments.last().map_or("", String::as_str);
            lookup.classify_use_target_is_trait(rel_path, u.line, leaf) == Some(false)
        } else {
            false
        };
        if non_trait {
            let sym = u.segments.join("::");
            findings.push(simple_hyg(
                "HYG-DEAD-UNDERSCORE-USE-001",
                rel_path,
                u.line,
                sym.clone(),
                None,
                format!("non-trait `use {sym} as _;` has no trait-import effect"),
            ));
        }
    }
}

pub(super) fn simple_hyg(
    kind: &str,
    file: &str,
    line: usize,
    symbol: String,
    test_only: Option<bool>,
    message: String,
) -> HygieneFinding {
    HygieneFinding {
        kind: kind.to_owned(),
        file: file.to_owned(),
        line,
        symbol,
        test_only,
        age_days: None,
        prod_lines: None,
        total_lines: None,
        tier: None,
        message,
    }
}

fn append_harness_orphans(
    paths: &WorkspacePaths,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), WorkspaceError> {
    if !paths.root.join(".agents/hooks.json").is_file()
        && !paths.root.join("boundaries.toml").is_file()
    {
        return Ok(());
    }
    let agents_dir = paths.root.join(".agents");
    if !agents_dir.is_dir() {
        return Ok(());
    }
    let managed: BTreeSet<&'static str> = crate::scaffold::managed_template_paths()
        .into_iter()
        .collect();
    for entry_res in WalkDir::new(&agents_dir) {
        let entry = entry_res.map_err(|err| WorkspaceError::Io {
            path: err.path().unwrap_or(&agents_dir).to_path_buf(),
            source: err
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("walkdir error")),
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel_raw) = entry.path().strip_prefix(&paths.root) else {
            continue;
        };
        let rel = path_to_slash_string(rel_raw)?;
        if !managed.contains(rel.as_str())
            && !rel.starts_with(".agents/.state/")
            && !rel.starts_with(".agents/skills/")
        {
            findings.push(simple_hyg(
                "HYG-HARNESS-ORPHAN-001",
                &rel,
                1,
                rel.clone(),
                None,
                "unregistered harness file inside `.agents/` outside scaffold manifest and `.agents/.state/`".to_owned(),
            ));
        }
    }
    Ok(())
}

fn collect_known_crates(metadata: &Metadata) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for pkg in &metadata.packages {
        set.insert(pkg.name.replace('-', "_"));
        for t in &pkg.targets {
            if t.kind
                .iter()
                .any(|k| matches!(k, TargetKind::Lib | TargetKind::ProcMacro))
            {
                set.insert(t.name.replace('-', "_"));
            }
        }
    }
    for pkg in workspace_packages(metadata) {
        for dep in &pkg.dependencies {
            set.insert(dep.name.replace('-', "_"));
            if let Some(rename) = &dep.rename {
                set.insert(rename.replace('-', "_"));
            }
        }
    }
    set
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetModOrigin {
    CrateRoot,
    Submodule,
}

fn append_duplicate_target_mods(
    paths: &WorkspacePaths,
    ctx: &V61HygieneCtx<'_>,
    findings: &mut Vec<HygieneFinding>,
) {
    for pkg in workspace_packages(ctx.metadata) {
        let Some(lib_target) = pkg.targets.iter().find(|t| {
            t.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::Lib
                        | TargetKind::ProcMacro
                        | TargetKind::CDyLib
                        | TargetKind::DyLib
                        | TargetKind::RLib
                        | TargetKind::StaticLib
                )
            })
        }) else {
            continue;
        };
        let lib_abs =
            strip_windows_verbatim_prefix(lib_target.src_path.as_std_path().to_path_buf());
        let Ok(lib_root) = paths.resolve_jailed_path(&lib_abs) else {
            continue;
        };
        let bin_roots: Vec<String> = pkg
            .targets
            .iter()
            .filter(|t| t.kind.iter().any(|k| matches!(k, TargetKind::Bin)))
            .filter_map(|t| {
                let abs = strip_windows_verbatim_prefix(t.src_path.as_std_path().to_path_buf());
                abs.is_file()
                    .then(|| paths.resolve_jailed_path(&abs).ok())
                    .flatten()
            })
            .collect();
        if bin_roots.is_empty() || !lib_abs.is_file() {
            continue;
        }
        let lib_owned = collect_owned_mod_files(paths, ctx.graph, &lib_root);
        for bin_root in bin_roots {
            scan_bin_duplicate_mods(
                paths,
                ctx,
                &DupModRoots {
                    lib_root: &lib_root,
                    lib_owned: &lib_owned,
                    bin_root: &bin_root,
                },
                findings,
            );
        }
    }
}

fn collect_owned_mod_files(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    root_rel: &str,
) -> BTreeSet<String> {
    let mut owned = BTreeSet::new();
    let mut queue = VecDeque::from([(root_rel.to_owned(), TargetModOrigin::CrateRoot)]);
    while let Some((rel, origin)) = queue.pop_front() {
        if !owned.insert(rel.clone()) {
            continue;
        }
        for (_, child_rel) in collect_direct_external_mods(paths, graph, &rel, origin) {
            queue.push_back((child_rel, TargetModOrigin::Submodule));
        }
    }
    owned
}

struct DupModRoots<'a> {
    lib_root: &'a str,
    lib_owned: &'a BTreeSet<String>,
    bin_root: &'a str,
}

fn scan_bin_duplicate_mods(
    paths: &WorkspacePaths,
    ctx: &V61HygieneCtx<'_>,
    roots: &DupModRoots<'_>,
    findings: &mut Vec<HygieneFinding>,
) {
    let DupModRoots {
        lib_root,
        lib_owned,
        bin_root,
    } = *roots;
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from([(bin_root.to_owned(), TargetModOrigin::CrateRoot)]);
    while let Some((rel, origin)) = queue.pop_front() {
        if !visited.insert(rel.clone()) || rel == lib_root {
            continue;
        }
        for (decl_name, child_rel) in collect_direct_external_mods(paths, ctx.graph, &rel, origin) {
            if lib_owned.contains(&child_rel) {
                if ctx.scope_files.is_none_or(|s| s.contains(&rel)) {
                    findings.push(simple_hyg(
                        "HYG-DUP-MOD-001",
                        &rel,
                        1,
                        decl_name,
                        None,
                        format!(
                            "binary target re-declares module file `{child_rel}` already owned by library target `{lib_root}`; import from the library crate instead"
                        ),
                    ));
                }
            } else {
                queue.push_back((child_rel, TargetModOrigin::Submodule));
            }
        }
    }
}

fn collect_direct_external_mods(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    rel_path: &str,
    origin: TargetModOrigin,
) -> Vec<(String, String)> {
    let Some(analyzed) = graph.files.get(rel_path) else {
        return Vec::new();
    };
    let abs_file = paths.root.join(rel_path);
    let parent_dir = abs_file.parent().unwrap_or(&paths.root);
    let file_name = abs_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let search_dir = if origin == TargetModOrigin::CrateRoot || file_name == "mod.rs" {
        parent_dir.to_path_buf()
    } else {
        let stem = abs_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        parent_dir.join(stem)
    };
    let mut out = Vec::new();
    collect_decl_children(
        paths,
        &search_dir,
        parent_dir,
        &analyzed.summary.mod_decls,
        &mut out,
    );
    out
}

fn collect_decl_children(
    paths: &WorkspacePaths,
    default_search_dir: &Path,
    path_attr_base_dir: &Path,
    decls: &[ModDecl],
    out: &mut Vec<(String, String)>,
) {
    for decl in decls {
        if decl.is_cfg_test {
            continue;
        }
        if decl.is_inline {
            let child_dir = decl.path_attr.as_ref().map_or_else(
                || default_search_dir.join(&decl.name),
                |p| path_attr_base_dir.join(p),
            );
            collect_decl_children(paths, &child_dir, &child_dir, &decl.children, out);
            continue;
        }
        let cand: Option<PathBuf> = if let Some(path_attr) = &decl.path_attr {
            let explicit = path_attr_base_dir.join(path_attr);
            explicit.is_file().then_some(explicit)
        } else {
            let flat = default_search_dir.join(format!("{}.rs", decl.name));
            if flat.is_file() {
                Some(flat)
            } else {
                let mod_rs = default_search_dir.join(&decl.name).join("mod.rs");
                mod_rs.is_file().then_some(mod_rs)
            }
        };
        if let Some(abs_child) = cand
            && let Ok(child_rel) = paths.resolve_jailed_path(&abs_child)
        {
            out.push((decl.name.clone(), child_rel));
        }
    }
}

pub(super) fn collect_string_fields(
    items: &[syn::Item],
) -> std::collections::BTreeMap<(String, String), bool> {
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        if let syn::Item::Mod(m) = item
            && !crate::graph::rules::attrs_have_cfg_test(&m.attrs)
            && let Some((_, inner)) = &m.content
        {
            map.extend(collect_string_fields(inner));
        } else if let syn::Item::Struct(s) = item
            && !crate::graph::rules::attrs_have_cfg_test(&s.attrs)
            && let syn::Fields::Named(n) = &s.fields
        {
            for f in &n.named {
                if let Some(id) = &f.ident
                    && is_string_type(&f.ty)
                {
                    map.insert((s.ident.to_string(), id.to_string()), true);
                }
            }
        }
    }
    map
}

pub(super) fn is_string_type(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(r) => is_string_type(&r.elem),
        syn::Type::Paren(p) => is_string_type(&p.elem),
        syn::Type::Group(g) => is_string_type(&g.elem),
        syn::Type::Path(tp) => tp.path.segments.last().is_some_and(|s| {
            s.ident == "str"
                || s.ident == "String"
                || (s.ident == "Cow" && matches!(&s.arguments, syn::PathArguments::AngleBracketed(ab) if ab.args.iter().any(|a| matches!(a, syn::GenericArgument::Type(t) if is_string_type(t)))))
        }),
        _ => false,
    }
}

const OVER_SLICE_COMBINED_PROD_CAP: usize = 500;
const TOPDOWN_MIN_PROD_LINES: usize = 80;
const TOPDOWN_MAX_ENTRY_LINE: usize = 40;
const TOPDOWN_MIN_PRIV_FNS_BEFORE: usize = 2;

fn append_over_slice_hygiene(
    paths: &WorkspacePaths,
    ctx: &V61HygieneCtx<'_>,
    findings: &mut Vec<HygieneFinding>,
) {
    for (rel_path, analyzed) in &ctx.graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        if matches!(file_name, "lib.rs" | "main.rs" | "build.rs" | "mod.rs") {
            continue;
        }
        let children =
            collect_direct_external_mods(paths, ctx.graph, rel_path, TargetModOrigin::Submodule);
        if children.is_empty() {
            continue;
        }
        let in_scope = ctx.scope_files.is_none_or(|s| {
            s.contains(rel_path) || children.iter().any(|(_, child_rel)| s.contains(child_rel))
        });
        if !in_scope {
            continue;
        }
        let Ok(parent_src) = std::fs::read_to_string(paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(parent_ast) = syn::parse_file(&parent_src) else {
            continue;
        };
        let has_cfg_child = parent_ast.items.iter().any(|item| {
            matches!(item, syn::Item::Mod(m)
                if m.content.is_none()
                    && !crate::graph::rules::attrs_have_cfg_test(&m.attrs)
                    && m.attrs.iter().any(|a| a.path().is_ident("cfg")))
        });
        if has_cfg_child
            || children_have_companion_asset(&paths.root, &children)
            || is_public_catalog_barrel(&parent_ast, &children, ctx.graph)
        {
            continue;
        }
        let child_prod: usize = children
            .iter()
            .filter_map(|(_, child_rel)| ctx.graph.files.get(child_rel))
            .map(|c| c.summary.prod_lines)
            .sum();
        let combined = analyzed.summary.prod_lines.saturating_add(child_prod);
        if combined < OVER_SLICE_COMBINED_PROD_CAP {
            let names: Vec<&str> = children.iter().map(|(n, _)| n.as_str()).collect();
            findings.push(simple_hyg(
                "HYG-OVER-SLICE-001",
                rel_path,
                1,
                rel_path.clone(),
                None,
                format!(
                    "parent `{rel_path}` + child submodule(s) [{}] total {combined} prod LOC (< {OVER_SLICE_COMBINED_PROD_CAP}); merge into parent for cohesion",
                    names.join(", ")
                ),
            ));
        }
    }
}

fn children_have_companion_asset(root: &Path, children: &[(String, String)]) -> bool {
    let mut dir_cache: std::collections::BTreeMap<PathBuf, BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for (_, child_rel) in children {
        let abs = root.join(child_rel);
        let (Some(dir), Some(stem)) = (abs.parent(), abs.file_stem().and_then(|s| s.to_str()))
        else {
            continue;
        };
        let stems = dir_cache.entry(dir.to_path_buf()).or_insert_with(|| {
            let mut found = BTreeSet::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && p.extension()
                            .is_some_and(|ext| !ext.eq_ignore_ascii_case("rs"))
                        && let Some(s) = p.file_stem().and_then(|s| s.to_str())
                    {
                        found.insert(s.to_owned());
                    }
                }
            }
            found
        });
        if stems.contains(stem) {
            return true;
        }
    }
    false
}

fn is_public_catalog_barrel(
    parent_ast: &syn::File,
    children: &[(String, String)],
    graph: &WorkspaceGraph,
) -> bool {
    use syn::{Item, Visibility};

    if children.len() < 4 {
        return false;
    }
    let mut pub_mods = 0usize;
    for item in &parent_ast.items {
        if let Some(attrs) = match item {
            Item::Mod(m) => Some(&m.attrs),
            Item::Fn(f) => Some(&f.attrs),
            Item::Struct(s) => Some(&s.attrs),
            Item::Enum(e) => Some(&e.attrs),
            Item::Impl(i) => Some(&i.attrs),
            Item::Trait(t) => Some(&t.attrs),
            Item::Static(s) => Some(&s.attrs),
            Item::Const(c) => Some(&c.attrs),
            Item::Union(u) => Some(&u.attrs),
            _ => None,
        } && crate::graph::rules::attrs_have_cfg_test(attrs)
        {
            continue;
        }
        match item {
            Item::Mod(m) if m.content.is_none() && matches!(m.vis, Visibility::Public(_)) => {
                pub_mods += 1;
            }
            Item::Fn(_)
            | Item::Struct(_)
            | Item::Enum(_)
            | Item::Impl(_)
            | Item::Trait(_)
            | Item::Static(_)
            | Item::Const(_)
            | Item::Union(_) => return false,
            _ => {}
        }
    }
    let populated = children
        .iter()
        .filter_map(|(_, child_rel)| graph.files.get(child_rel))
        .filter(|c| !c.summary.prod_item_kinds.is_empty())
        .count();
    pub_mods >= 4 && populated >= 4
}

fn append_topdown_layout_hygiene(
    paths: &WorkspacePaths,
    ctx: &V61HygieneCtx<'_>,
    findings: &mut Vec<HygieneFinding>,
) {
    use syn::{Item, Visibility};

    for (rel_path, analyzed) in &ctx.graph.files {
        if analyzed.role != FileRole::Prod
            || ctx.scope_files.is_some_and(|s| !s.contains(rel_path))
            || analyzed.summary.prod_lines < TOPDOWN_MIN_PROD_LINES
        {
            continue;
        }
        let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        if matches!(file_name, "lib.rs" | "main.rs" | "build.rs") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let mut first_entry: Option<usize> = None;
        let mut priv_fn_lines: Vec<usize> = Vec::new();
        for item in &ast.items {
            let (vis, line, is_priv_fn) = match item {
                Item::Struct(s) if !crate::graph::rules::attrs_have_cfg_test(&s.attrs) => {
                    (&s.vis, s.ident.span().start().line, false)
                }
                Item::Enum(e) if !crate::graph::rules::attrs_have_cfg_test(&e.attrs) => {
                    (&e.vis, e.ident.span().start().line, false)
                }
                Item::Trait(t) if !crate::graph::rules::attrs_have_cfg_test(&t.attrs) => {
                    (&t.vis, t.ident.span().start().line, false)
                }
                Item::Fn(f)
                    if !crate::graph::rules::attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(crate::graph::rules::is_test_fn_attr) =>
                {
                    (
                        &f.vis,
                        f.sig.ident.span().start().line,
                        matches!(f.vis, Visibility::Inherited),
                    )
                }
                _ => continue,
            };
            match vis {
                Visibility::Public(_) | Visibility::Restricted(_) if first_entry.is_none() => {
                    first_entry = Some(line);
                }
                Visibility::Inherited if is_priv_fn => priv_fn_lines.push(line),
                _ => {}
            }
        }
        let Some(entry_line) = first_entry else {
            continue;
        };
        let priv_before = priv_fn_lines.iter().filter(|&&ln| ln < entry_line).count();
        if priv_before >= TOPDOWN_MIN_PRIV_FNS_BEFORE && entry_line > TOPDOWN_MAX_ENTRY_LINE {
            findings.push(simple_hyg(
                "HYG-LAYOUT-TOPDOWN-001",
                rel_path,
                entry_line,
                rel_path.clone(),
                None,
                format!(
                    "{priv_before} private helper fn(s) precede first entrypoint at line {entry_line} (> {TOPDOWN_MAX_ENTRY_LINE}); reorder Newspaper Top-Down"
                ),
            ));
        }
    }
}
