mod ast_scope;
mod cohesion_signals;
mod crate_checks;
mod dead_config;
mod enum_partial;
mod facade_bucket;

pub(super) use ast_scope::WorkspaceAuditInput;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::{Metadata, TargetKind};
use toml::{Table, Value};

use crate::policy::{BoundariesPolicy, FileRole, PolicyMode, ZoneProfile};
use crate::workspace::{
    WorkspacePaths, path_to_slash_string, strip_windows_verbatim_prefix, workspace_packages,
};

use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;
use super::survivability_signals;
use facade_bucket::{
    ProdAuditFacts, StructBucketInfo, emit_facade_trait_signals, emit_god_bucket_signals,
    inspect_prod_file_audit,
};

const REQUIRED_WS_RUST_LINTS: [&str; 3] = [
    "unsafe_op_in_unsafe_fn",
    "unused_must_use",
    "let_underscore_drop",
];
const REQUIRED_WS_CLIPPY_LINTS: [&str; 10] = [
    "unwrap_used",
    "expect_used",
    "panic",
    "todo",
    "unimplemented",
    "dbg_macro",
    "let_underscore_must_use",
    "allow_attributes",
    "disallowed_methods",
    "perf",
];
const ASYNC_WS_CLIPPY_LINTS: [&str; 2] = ["await_holding_lock", "await_holding_refcell_ref"];
const ASYNC_DEP_NAMES: [&str; 4] = ["tokio", "futures", "async-std", "smol"];
const IO_DEP_NAMES: [&str; 17] = [
    "tokio",
    "ureq",
    "reqwest",
    "sqlx",
    "rusqlite",
    "axum",
    "winit",
    "wgpu",
    "libc",
    "nix",
    "windows",
    "windows-sys",
    "wasm-bindgen",
    "web-sys",
    "jni",
    "drm",
    "evdev",
];

pub(super) fn append_workspace_audit_signals(
    input: &WorkspaceAuditInput<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    check_workspace_lint_completeness(input.paths, input.metadata, input.scope_files, findings);
    check_feature_dag_pollution(input.paths, input.metadata, input.scope_files, findings);
    let lib_roots = collect_pure_lib_pkg_dirs(input.paths, input.metadata, input.policy);
    let lib_pub_mod_files = collect_lib_pub_mod_files(input.paths, input.metadata);
    let mut traits_seen: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut trait_impls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut struct_defs: BTreeMap<String, StructBucketInfo> = BTreeMap::new();
    let mut type_usages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cfg_mods = ast_scope::CfgModIndex::default();
    let mut crate_collector = crate_checks::CrateAuditCollector::default();
    let mut cohesion_collector = cohesion_signals::CohesionSignalCollector::default();
    let mut struct_smells = facade_bucket::StructSmellCollector::default();
    let mut dead_cfg = dead_config::DeadConfigCollector::default();
    let mut enum_part = enum_partial::EnumPartialCollector::default();
    for (rel_path, analyzed) in &input.graph.files {
        let in_scope = input.scope_files.is_none_or(|s| s.contains(rel_path));
        if analyzed.role == FileRole::Test && in_scope {
            if let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel_path))
                && let Ok(ast) = syn::parse_file(&src)
            {
                survivability_signals::inspect_test_file_vacuous_asserts(rel_path, &ast, findings);
            }
            continue;
        }
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let is_pure_lib = is_in_pure_lib(rel_path, &lib_roots);
        let mut facts = ProdAuditFacts {
            traits_seen: &mut traits_seen,
            trait_impls: &mut trait_impls,
            struct_defs: &mut struct_defs,
            type_usages: &mut type_usages,
        };
        cfg_mods.visit_file(rel_path, &ast, input.mod_idx);
        crate_collector.visit_file(
            &crate_checks::CrateFileVisit {
                rel_path,
                prod_lines: analyzed.summary.prod_lines,
                ast: &ast,
                in_scope,
                is_pure_lib,
            },
            findings,
        );
        cohesion_collector.visit_file(rel_path, &ast, in_scope, input.mod_idx);
        struct_smells.visit_file(rel_path, &ast, in_scope, input.mod_idx);
        dead_cfg.visit_file(rel_path, &ast, in_scope, input.mod_idx);
        enum_part.visit_file(rel_path, &ast, in_scope, input.mod_idx);
        inspect_prod_file_audit(rel_path, &ast, in_scope, &mut facts, findings);
    }
    let sf = input.scope_files;
    crate_collector.finish(sf, &lib_pub_mod_files, findings);
    cohesion_collector.finish(input.mod_idx, &cfg_mods, findings);
    struct_smells.finish(input.metadata, input.mod_idx, &cfg_mods, sf, findings);
    dead_cfg.finish(input.mod_idx, &cfg_mods, sf, findings);
    enum_part.finish(input.mod_idx, &cfg_mods, sf, findings);
    emit_facade_trait_signals(&traits_seen, &trait_impls, sf, findings);
    emit_god_bucket_signals(&struct_defs, &type_usages, sf, findings);
}

fn check_workspace_lint_completeness(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let Ok(raw) = std::fs::read_to_string(paths.root.join("Cargo.toml")) else {
        return;
    };
    let Ok(tbl) = toml::from_str::<Table>(&raw) else {
        return;
    };
    let lints_tbl = tbl
        .get("workspace")
        .and_then(Value::as_table)
        .and_then(|w| w.get("lints"))
        .and_then(Value::as_table)
        .or_else(|| tbl.get("lints").and_then(Value::as_table));
    let Some(lints) = lints_tbl else {
        return;
    };
    let rust = lints.get("rust").and_then(Value::as_table);
    let clippy = lints.get("clippy").and_then(Value::as_table);
    let ws_pkgs = workspace_packages(metadata);
    let missing = collect_missing_ws_lints(rust, clippy, &ws_pkgs);
    let manifest_denies_unsafe = is_denied(rust, "unsafe_code");
    let root_in_scope = scope_files.is_none_or(|s| s.contains("Cargo.toml"));
    if root_in_scope && !missing.is_empty() {
        push_sig(
            findings,
            "LINT-GOV-002",
            "Cargo.toml",
            1,
            missing.join(","),
            format!(
                "workspace lints table is missing Tier-1 deny lints: {}",
                missing.join(", ")
            ),
        );
    }
    let has_ws_lints = tbl
        .get("workspace")
        .and_then(Value::as_table)
        .and_then(|w| w.get("lints"))
        .is_some();
    let unsafe_check_pkgs: Vec<&cargo_metadata::Package> = ws_pkgs
        .iter()
        .copied()
        .filter(|pkg| {
            let pm = strip_windows_verbatim_prefix(pkg.manifest_path.as_std_path().to_path_buf());
            let ws_protected =
                has_ws_lints && manifest_denies_unsafe && member_inherits_ws_lints(&pm);
            !(ws_protected || member_own_lints_denies_unsafe(&pm))
        })
        .collect();
    let root_unsafe_unprotected = scope_files.is_none_or(|s| s.contains("Cargo.toml"))
        && has_ws_lints
        && !manifest_denies_unsafe;
    if !unsafe_check_pkgs.is_empty() {
        check_root_unsafe_attrs(
            paths,
            &unsafe_check_pkgs,
            scope_files,
            root_unsafe_unprotected,
            findings,
        );
    }
}

fn collect_missing_ws_lints(
    rust: Option<&Table>,
    clippy: Option<&Table>,
    ws_pkgs: &[&cargo_metadata::Package],
) -> Vec<String> {
    let mut missing = Vec::new();
    for lint in REQUIRED_WS_RUST_LINTS {
        if !is_denied(rust, lint) {
            missing.push(format!("rust.{lint}"));
        }
    }
    for lint in REQUIRED_WS_CLIPPY_LINTS {
        if !is_denied(clippy, lint) {
            missing.push(format!("clippy.{lint}"));
        }
    }
    let uses_async = ws_pkgs.iter().any(|pkg| {
        pkg.dependencies.iter().any(|d| {
            !matches!(d.kind, cargo_metadata::DependencyKind::Development)
                && ASYNC_DEP_NAMES.contains(&d.name.as_str())
        })
    });
    if uses_async {
        for lint in ASYNC_WS_CLIPPY_LINTS {
            if !is_denied(clippy, lint) {
                missing.push(format!("clippy.{lint}"));
            }
        }
    }
    missing
}

fn member_own_lints_denies_unsafe(manifest_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return false;
    };
    toml::from_str::<Table>(&raw)
        .ok()
        .and_then(|t| {
            t.get("lints")
                .and_then(Value::as_table)
                .and_then(|l| l.get("rust"))
                .and_then(Value::as_table)
                .cloned()
        })
        .is_some_and(|r| is_denied(Some(&r), "unsafe_code"))
}

fn member_inherits_ws_lints(manifest_path: &std::path::Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return false;
    };
    toml::from_str::<Table>(&raw)
        .ok()
        .and_then(|t| t.get("lints").and_then(Value::as_table).cloned())
        .and_then(|l| l.get("workspace").and_then(Value::as_bool))
        == Some(true)
}

fn check_root_unsafe_attrs(
    paths: &WorkspacePaths,
    ws_pkgs: &[&cargo_metadata::Package],
    scope_files: Option<&BTreeSet<String>>,
    root_unsafe_unprotected: bool,
    findings: &mut Vec<SignalFinding>,
) {
    for &pkg in ws_pkgs {
        let pm = strip_windows_verbatim_prefix(pkg.manifest_path.as_std_path().to_path_buf());
        let rel_manifest = rel_from_root(&paths.root, pkg.manifest_path.as_std_path());
        let manifest_touched = scope_files.is_none_or(|s| s.contains(&rel_manifest))
            || (root_unsafe_unprotected && member_inherits_ws_lints(&pm));
        for target in &pkg.targets {
            if !target.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::Bin
                        | TargetKind::Lib
                        | TargetKind::ProcMacro
                        | TargetKind::CDyLib
                        | TargetKind::DyLib
                        | TargetKind::RLib
                        | TargetKind::StaticLib
                )
            }) {
                continue;
            }
            let src_path = target.src_path.as_std_path();
            let rel = rel_from_root(&paths.root, src_path);
            let target_touched = scope_files.is_none_or(|s| s.contains(&rel));
            if !manifest_touched && !target_touched {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(src_path) else {
                continue;
            };
            if !has_unsafe_code_guard(&content) {
                push_sig(
                    findings,
                    "LINT-GOV-002",
                    &rel,
                    1,
                    "missing_unsafe_code_attr".to_owned(),
                    format!(
                        "crate/binary root `{rel}` lacks `#![forbid(unsafe_code)]` or `#![deny(unsafe_code)]`"
                    ),
                );
            }
        }
    }
}

fn check_feature_dag_pollution(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let mut diags = Vec::new();
    crate::boundary::check_feature_sliced_deps(&paths.root, metadata, scope_files, &mut diags);
    for d in diags {
        push_sig(
            findings,
            "ARCH-FEAT-DAG-003",
            &d.file,
            d.line,
            d.baseline_key.unwrap_or_else(|| d.rule_id.clone()),
            d.message,
        );
    }
}

fn collect_pure_lib_pkg_dirs(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    policy: &BoundariesPolicy,
) -> Vec<String> {
    let mut dirs = Vec::new();
    for pkg in workspace_packages(metadata) {
        let has_bin = pkg
            .targets
            .iter()
            .any(|t| t.kind.contains(&TargetKind::Bin));
        let has_ffi_lib = pkg.targets.iter().any(|t| {
            t.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::CDyLib | TargetKind::DyLib | TargetKind::StaticLib
                )
            })
        });
        let has_lib = pkg
            .targets
            .iter()
            .any(|t| t.kind.contains(&TargetKind::Lib));
        let pkg_norm = pkg.name.replace('-', "_");
        let is_explicit_shell = policy.policy_mode == PolicyMode::Explicit
            && policy.zones.iter().any(|z| {
                if z.profile != ZoneProfile::AppShell {
                    return false;
                }
                let in_crates = z.crates.iter().any(|c| c.replace('-', "_") == pkg_norm);
                let in_mods = z.modules.iter().any(|m| m.replace('-', "_") == pkg_norm);
                in_crates || in_mods
            });
        let has_io_dep = pkg.dependencies.iter().any(|d| {
            !matches!(d.kind, cargo_metadata::DependencyKind::Development)
                && IO_DEP_NAMES.contains(&d.name.as_str())
        });
        if has_lib && !has_bin && !has_ffi_lib && !is_explicit_shell && !has_io_dep {
            let dir = pkg
                .manifest_path
                .as_std_path()
                .parent()
                .unwrap_or(&paths.root);
            dirs.push(rel_from_root(&paths.root, dir));
        }
    }
    dirs
}

fn collect_lib_pub_mod_files(paths: &WorkspacePaths, metadata: &Metadata) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for pkg in workspace_packages(metadata) {
        for target in &pkg.targets {
            let is_lib_target = target.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::Lib
                        | TargetKind::ProcMacro
                        | TargetKind::CDyLib
                        | TargetKind::DyLib
                        | TargetKind::RLib
                        | TargetKind::StaticLib
                )
            });
            if !is_lib_target {
                continue;
            }
            let abs = strip_windows_verbatim_prefix(target.src_path.as_std_path().to_path_buf());
            if abs.is_file() {
                let crate_src_dir = abs.parent().unwrap_or(&paths.root);
                walk_pub_mods(paths, &abs, crate_src_dir, true, &mut out);
            }
        }
    }
    out
}

struct ModWalkCtx<'a> {
    paths: &'a WorkspacePaths,
    crate_src_dir: &'a Path,
    search_dir: &'a Path,
    attr_base_dir: &'a Path,
}

fn walk_pub_mods(
    paths: &WorkspacePaths,
    abs_file: &Path,
    crate_src_dir: &Path,
    is_root: bool,
    out: &mut BTreeSet<String>,
) {
    let Ok(rel) = paths.resolve_jailed_path(abs_file) else {
        return;
    };
    if !out.insert(rel) {
        return;
    }
    let Ok(src) = std::fs::read_to_string(abs_file) else {
        return;
    };
    let Ok(ast) = syn::parse_file(&src) else {
        return;
    };
    let (parent_dir, search_dir) = mod_dirs_for_file(paths, abs_file, is_root);
    let ctx = ModWalkCtx {
        paths,
        crate_src_dir,
        search_dir: &search_dir,
        attr_base_dir: parent_dir,
    };
    walk_pub_mod_items(&ctx, &ast.items, out);
}

enum ExportedSym {
    Glob,
    Named(String),
    Anon,
}

struct PubUseEntry {
    segs: Vec<String>,
    imported_name: Option<String>,
    exported: ExportedSym,
}

fn walk_pub_use_reexports(
    paths: &WorkspacePaths,
    abs_file: &Path,
    crate_src_dir: &Path,
    wanted_sym: Option<&str>,
    visited: &mut BTreeSet<(String, Option<String>)>,
    out: &mut BTreeSet<String>,
) {
    let Ok(rel) = paths.resolve_jailed_path(abs_file) else {
        return;
    };
    if !visited.insert((rel.clone(), wanted_sym.map(str::to_owned))) {
        return;
    }
    out.insert(rel);
    let Ok(src) = std::fs::read_to_string(abs_file) else {
        return;
    };
    let Ok(ast) = syn::parse_file(&src) else {
        return;
    };
    let (parent_dir, search_dir) = mod_dirs_for_file(paths, abs_file, false);
    let ctx = ModWalkCtx {
        paths,
        crate_src_dir,
        search_dir: &search_dir,
        attr_base_dir: parent_dir,
    };
    walk_pub_use_items(&ctx, &ast.items, wanted_sym, visited, out);
}

fn mod_dirs_for_file<'a>(
    paths: &'a WorkspacePaths,
    abs_file: &'a Path,
    is_root: bool,
) -> (&'a Path, std::path::PathBuf) {
    let parent_dir = abs_file.parent().unwrap_or(&paths.root);
    let fname = abs_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let search_dir = if is_root || fname == "mod.rs" {
        parent_dir.to_path_buf()
    } else {
        let stem = abs_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        parent_dir.join(stem)
    };
    (parent_dir, search_dir)
}

fn walk_pub_use_items(
    ctx: &ModWalkCtx<'_>,
    items: &[syn::Item],
    wanted_sym: Option<&str>,
    visited: &mut BTreeSet<(String, Option<String>)>,
    out: &mut BTreeSet<String>,
) {
    for item in items {
        let syn::Item::Use(u) = item else {
            continue;
        };
        if !matches!(u.vis, syn::Visibility::Public(_))
            || crate::graph::rules::attrs_have_cfg_test(&u.attrs)
        {
            continue;
        }
        let mut entries = Vec::new();
        flatten_pub_use_tree(&u.tree, &[], &mut entries);
        for entry in entries {
            if matches!(entry.exported, ExportedSym::Anon) {
                continue;
            }
            if let Some(sym) = wanted_sym {
                let matches_sym = matches!(&entry.exported, ExportedSym::Glob)
                    || matches!(&entry.exported, ExportedSym::Named(n) if n == sym);
                if !matches_sym {
                    continue;
                }
            }
            if let Some((target_file, matched_all)) = resolve_reexport_mod_file(ctx, &entry.segs) {
                let next_sym = if matched_all {
                    None
                } else {
                    entry.imported_name.as_deref()
                };
                walk_pub_use_reexports(
                    ctx.paths,
                    &target_file,
                    ctx.crate_src_dir,
                    next_sym,
                    visited,
                    out,
                );
            }
        }
    }
}

fn flatten_pub_use_tree(tree: &syn::UseTree, prefix: &[String], out: &mut Vec<PubUseEntry>) {
    match tree {
        syn::UseTree::Path(p) => {
            let mut next = prefix.to_vec();
            next.push(p.ident.to_string());
            flatten_pub_use_tree(&p.tree, &next, out);
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.to_vec();
            let (imported, exported) = if n.ident == "self" {
                let exp = prefix
                    .last()
                    .cloned()
                    .map_or(ExportedSym::Glob, ExportedSym::Named);
                (None, exp)
            } else {
                let name = n.ident.to_string();
                full.push(name.clone());
                (Some(name.clone()), ExportedSym::Named(name))
            };
            if !full.is_empty() {
                out.push(PubUseEntry {
                    segs: full,
                    imported_name: imported,
                    exported,
                });
            }
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.to_vec();
            let rename = r.rename.to_string();
            let imported = if r.ident == "self" {
                None
            } else {
                let orig = r.ident.to_string();
                full.push(orig.clone());
                Some(orig)
            };
            let exported = if rename == "_" {
                ExportedSym::Anon
            } else {
                ExportedSym::Named(rename)
            };
            if !full.is_empty() {
                out.push(PubUseEntry {
                    segs: full,
                    imported_name: imported,
                    exported,
                });
            }
        }
        syn::UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.push(PubUseEntry {
                    segs: prefix.to_vec(),
                    imported_name: None,
                    exported: ExportedSym::Glob,
                });
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                flatten_pub_use_tree(item, prefix, out);
            }
        }
    }
}

fn resolve_reexport_mod_file(
    ctx: &ModWalkCtx<'_>,
    segs: &[String],
) -> Option<(std::path::PathBuf, bool)> {
    let first = segs.first()?.as_str();
    let (mut cur_dir, start_idx) = match first {
        "crate" => (ctx.crate_src_dir.to_path_buf(), 1),
        "self" => (ctx.search_dir.to_path_buf(), 1),
        "super" => {
            let mut dir = ctx.search_dir.to_path_buf();
            let mut idx = 0;
            while segs.get(idx).map(String::as_str) == Some("super") {
                if dir == ctx.crate_src_dir || !dir.starts_with(ctx.crate_src_dir) {
                    return None;
                }
                let next = dir.parent()?.to_path_buf();
                if !next.starts_with(ctx.crate_src_dir) {
                    return None;
                }
                dir = next;
                idx += 1;
            }
            (dir, idx)
        }
        _ => (ctx.search_dir.to_path_buf(), 0),
    };
    let mut last_file = None;
    let mut matched_segs = start_idx;
    for seg in segs.iter().skip(start_idx) {
        let flat = cur_dir.join(format!("{seg}.rs"));
        let mod_rs = cur_dir.join(seg).join("mod.rs");
        if flat.is_file() {
            last_file = Some(flat);
            cur_dir = cur_dir.join(seg);
            matched_segs += 1;
        } else if mod_rs.is_file() {
            last_file = Some(mod_rs);
            cur_dir = cur_dir.join(seg);
            matched_segs += 1;
        } else {
            break;
        }
    }
    last_file.map(|f| (f, matched_segs == segs.len()))
}

fn walk_pub_mod_items(ctx: &ModWalkCtx<'_>, items: &[syn::Item], out: &mut BTreeSet<String>) {
    let mut visited = BTreeSet::new();
    walk_pub_use_items(ctx, items, None, &mut visited, out);
    for item in items {
        let syn::Item::Mod(m) = item else {
            continue;
        };
        if !matches!(m.vis, syn::Visibility::Public(_))
            || crate::graph::rules::attrs_have_cfg_test(&m.attrs)
        {
            continue;
        }
        let path_attr = m.attrs.iter().find_map(|a| {
            a.path().is_ident("path").then_some(()).and_then(|()| {
                let syn::Meta::NameValue(nv) = &a.meta else {
                    return None;
                };
                let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                else {
                    return None;
                };
                Some(s.value())
            })
        });
        if let Some((_, inner)) = &m.content {
            let child_dir = path_attr.as_ref().map_or_else(
                || ctx.search_dir.join(m.ident.to_string()),
                |p| ctx.attr_base_dir.join(p),
            );
            let inner_ctx = ModWalkCtx {
                paths: ctx.paths,
                crate_src_dir: ctx.crate_src_dir,
                search_dir: &child_dir,
                attr_base_dir: &child_dir,
            };
            walk_pub_mod_items(&inner_ctx, inner, out);
            continue;
        }
        let child = if let Some(explicit) = path_attr {
            let p = ctx.attr_base_dir.join(explicit);
            p.is_file().then_some(p)
        } else {
            let flat = ctx.search_dir.join(format!("{}.rs", m.ident));
            if flat.is_file() {
                Some(flat)
            } else {
                let mod_rs = ctx.search_dir.join(m.ident.to_string()).join("mod.rs");
                mod_rs.is_file().then_some(mod_rs)
            }
        };
        if let Some(abs_child) = child {
            walk_pub_mods(ctx.paths, &abs_child, ctx.crate_src_dir, false, out);
        }
    }
}

fn is_in_pure_lib(rel_path: &str, lib_roots: &[String]) -> bool {
    lib_roots.iter().any(|root| {
        if root.is_empty() {
            rel_path.starts_with("src/")
        } else {
            rel_path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with("/src/"))
        }
    })
}

fn is_denied(tbl: Option<&Table>, key: &str) -> bool {
    let Some(val) = tbl.and_then(|t| t.get(key)) else {
        return false;
    };
    let lvl = match val {
        Value::String(s) => s.as_str(),
        Value::Table(t) => t.get("level").and_then(Value::as_str).unwrap_or(""),
        _ => "",
    };
    matches!(lvl, "deny" | "forbid")
}

fn has_unsafe_code_guard(content: &str) -> bool {
    let Ok(ast) = syn::parse_file(content) else {
        return false;
    };
    ast.attrs.iter().any(|attr| {
        if !matches!(attr.style, syn::AttrStyle::Inner(_)) {
            return false;
        }
        let p = attr.path();
        if !p.is_ident("forbid") && !p.is_ident("deny") {
            return false;
        }
        let mut found = false;
        let _res = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("unsafe_code") {
                found = true;
            }
            if meta.input.peek(syn::Token![=]) {
                let _expr: syn::Expr = meta.value()?.parse()?;
            }
            Ok(())
        });
        found
    })
}

fn rel_from_root(root: &Path, path: &Path) -> String {
    let clean_root = strip_windows_verbatim_prefix(root.to_path_buf());
    let clean_path = strip_windows_verbatim_prefix(path.to_path_buf());
    clean_path
        .strip_prefix(&clean_root)
        .ok()
        .and_then(|p| path_to_slash_string(p).ok())
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
}
