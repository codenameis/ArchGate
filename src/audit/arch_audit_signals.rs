mod cohesion_signals;
mod crate_checks;
mod facade_bucket;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::{Metadata, TargetKind};
use toml::{Table, Value};

use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;
use crate::workspace::{
    WorkspacePaths, path_to_slash_string, strip_windows_verbatim_prefix, workspace_packages,
};

use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;
use super::survivability_signals;
use facade_bucket::{
    ProdAuditFacts, ProdFileScope, StructBucketInfo, emit_facade_trait_signals,
    emit_god_bucket_signals, inspect_prod_file_audit,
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

pub(super) fn append_workspace_audit_signals(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    check_workspace_lint_completeness(paths, metadata, scope_files, findings);
    check_feature_dag_pollution(paths, metadata, scope_files, findings);
    let lib_roots = collect_pure_lib_pkg_dirs(paths, metadata);
    let mut traits_seen: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut trait_impls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut struct_defs: BTreeMap<String, StructBucketInfo> = BTreeMap::new();
    let mut type_usages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut crate_collector = crate_checks::CrateAuditCollector::default();
    let mut cohesion_collector = cohesion_signals::CohesionSignalCollector::default();
    let mut struct_smells = facade_bucket::StructSmellCollector::default();

    for (rel_path, analyzed) in &graph.files {
        let in_scope = scope_files.is_none_or(|s| s.contains(rel_path));
        if analyzed.role == FileRole::Test && in_scope {
            if let Ok(src) = std::fs::read_to_string(paths.root.join(rel_path))
                && let Ok(ast) = syn::parse_file(&src)
            {
                survivability_signals::inspect_test_file_vacuous_asserts(rel_path, &ast, findings);
            }
            continue;
        }
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let mut facts = ProdAuditFacts {
            traits_seen: &mut traits_seen,
            trait_impls: &mut trait_impls,
            struct_defs: &mut struct_defs,
            type_usages: &mut type_usages,
        };
        let file_scope = if !in_scope {
            ProdFileScope::External
        } else if is_in_pure_lib(rel_path, &lib_roots) {
            ProdFileScope::PureLib
        } else {
            ProdFileScope::Workspace
        };
        crate_collector.visit_file(rel_path, analyzed.summary.prod_lines, &ast, in_scope);
        cohesion_collector.visit_file(rel_path, &ast, in_scope);
        struct_smells.visit_file(rel_path, &ast, in_scope);
        inspect_prod_file_audit(rel_path, &ast, file_scope, &mut facts, findings);
    }
    crate_collector.finish(scope_files, findings);
    cohesion_collector.finish(findings);
    struct_smells.finish(metadata, scope_files, findings);
    emit_facade_trait_signals(&traits_seen, &trait_impls, scope_files, findings);
    emit_god_bucket_signals(&struct_defs, &type_usages, scope_files, findings);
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

fn collect_pure_lib_pkg_dirs(paths: &WorkspacePaths, metadata: &Metadata) -> Vec<String> {
    let mut dirs = Vec::new();
    for pkg in workspace_packages(metadata) {
        let has_bin = pkg
            .targets
            .iter()
            .any(|t| t.kind.contains(&TargetKind::Bin));
        let has_lib = pkg
            .targets
            .iter()
            .any(|t| t.kind.contains(&TargetKind::Lib));
        let has_io_dep = pkg.dependencies.iter().any(|d| {
            !matches!(d.kind, cargo_metadata::DependencyKind::Development)
                && facade_bucket::is_io_dep(d.name.as_str())
        });
        if has_lib && !has_bin && !has_io_dep {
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
