use std::collections::BTreeSet;

use cargo_metadata::{Metadata, TargetKind};
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, Item, Macro};
use toml::Value;

use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::workspace::{
    WorkspacePaths, path_to_slash_string, strip_windows_verbatim_prefix, workspace_packages,
};

use super::hygiene::HygieneFinding;
use super::hygiene_rules::simple_hyg;

const ASYNC_RUNTIMES: [&str; 4] = ["tokio", "async-std", "futures", "smol"];
const ROOT_ALWAYS_RUST_LINTS: [&str; 2] = ["unused_must_use", "let_underscore_drop"];
const ROOT_ALWAYS_CLIPPY_LINTS: [&str; 6] = [
    "let_underscore_must_use",
    "allow_attributes",
    "unwrap_used",
    "expect_used",
    "panic",
    "disallowed_methods",
];
const ENTRY_GUARD_LINTS: [&str; 4] = ["unwrap_used", "expect_used", "panic", "disallowed_methods"];
const BIN_BAN_ASSERT_MACROS: [&str; 3] = ["assert", "assert_eq", "assert_ne"];

pub(super) fn append_lint_governance(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<HygieneFinding>,
) {
    let Some(val) = read_toml_value(&paths.root.join("Cargo.toml")) else {
        return;
    };
    let ws_lints = val.get("workspace").and_then(|w| w.get("lints"));
    let Some(lints_tbl) = ws_lints.or_else(|| val.get("lints")) else {
        return;
    };
    let is_workspace_lints = ws_lints.is_some();
    let is_workspace = val.get("workspace").is_some() || workspace_packages(metadata).len() > 1;
    let rust_tbl = lints_tbl.get("rust").and_then(Value::as_table);
    let clippy_tbl = lints_tbl.get("clippy").and_then(Value::as_table);
    let has_disallowed_macros = std::fs::read_to_string(paths.root.join("clippy.toml"))
        .is_ok_and(|raw_clippy| raw_clippy.contains("disallowed-macros"));
    let uses_async = workspace_packages(metadata).iter().any(|pkg| {
        pkg.dependencies.iter().any(|d| {
            !matches!(d.kind, cargo_metadata::DependencyKind::Development)
                && ASYNC_RUNTIMES.contains(&d.name.as_str())
        })
    });

    let scope = if is_workspace {
        ManifestScope::Workspace
    } else {
        ManifestScope::SinglePackage
    };
    if scope_files.is_none_or(|s| s.contains("Cargo.toml")) {
        let missing = collect_missing_root_lints(
            rust_tbl,
            clippy_tbl,
            &RootLintFlags {
                has_disallowed_macros,
                uses_async,
                scope,
            },
        );
        if !missing.is_empty() {
            let joined = missing.join(",");
            let msg = format!(
                "Cargo.toml is missing core type-safety lints: {joined} (enable to prevent UTF-8/indexing/silent-drop/panic bugs)"
            );
            findings.push(simple_hyg(
                "HYG-LINTS-GAP-001",
                "Cargo.toml",
                1,
                joined,
                None,
                msg,
            ));
        }
    }

    if is_workspace {
        let origin = if is_workspace_lints {
            RootLintsOrigin::Workspace
        } else {
            RootLintsOrigin::RootPackage
        };
        let ctx = MemberGovCtx {
            paths,
            metadata,
            graph,
            root_clippy: clippy_tbl,
            origin,
            has_disallowed_macros,
            uses_async,
            scope_files,
        };
        check_member_targets(&ctx, findings);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestScope {
    Workspace,
    SinglePackage,
}

struct RootLintFlags {
    has_disallowed_macros: bool,
    uses_async: bool,
    scope: ManifestScope,
}

fn collect_missing_root_lints(
    rust_tbl: Option<&toml::map::Map<String, Value>>,
    clippy_tbl: Option<&toml::map::Map<String, Value>>,
    flags: &RootLintFlags,
) -> Vec<&'static str> {
    let has = |tbl: Option<&toml::map::Map<String, Value>>, name: &str| {
        tbl.and_then(|m| m.get(name)).is_some_and(is_deny_value)
    };
    let mut missing = Vec::new();
    for lint in ROOT_ALWAYS_RUST_LINTS {
        if !has(rust_tbl, lint) {
            missing.push(lint);
        }
    }
    for lint in ROOT_ALWAYS_CLIPPY_LINTS {
        if !has(clippy_tbl, lint) {
            missing.push(lint);
        }
    }
    if !has(clippy_tbl, "indexing_slicing") && !has(clippy_tbl, "string_slice") {
        missing.push("indexing_slicing|string_slice");
    }
    if flags.has_disallowed_macros && !has(clippy_tbl, "disallowed_macros") {
        missing.push("disallowed_macros");
    }
    if flags.uses_async {
        for lint in ["await_holding_lock", "await_holding_refcell_ref"] {
            if !has(clippy_tbl, lint) {
                missing.push(lint);
            }
        }
    }
    if flags.scope == ManifestScope::Workspace && !has(clippy_tbl, "unreachable") {
        missing.push("unreachable");
    }
    missing
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootLintsOrigin {
    Workspace,
    RootPackage,
}

struct MemberGovCtx<'a> {
    paths: &'a WorkspacePaths,
    metadata: &'a Metadata,
    graph: &'a WorkspaceGraph,
    root_clippy: Option<&'a toml::map::Map<String, Value>>,
    origin: RootLintsOrigin,
    has_disallowed_macros: bool,
    uses_async: bool,
    scope_files: Option<&'a BTreeSet<String>>,
}

fn rel_slash(root: &std::path::Path, abs: &std::path::Path) -> Option<String> {
    let rel = abs.strip_prefix(root).ok()?;
    path_to_slash_string(rel).ok()
}

fn missing_entry_guards(
    clippy_tbl: Option<&toml::map::Map<String, Value>>,
    has_disallowed_macros: bool,
) -> Vec<&'static str> {
    ENTRY_GUARD_LINTS
        .iter()
        .copied()
        .chain(has_disallowed_macros.then_some("disallowed_macros"))
        .filter(|lint| {
            !clippy_tbl
                .and_then(|m| m.get(*lint))
                .is_some_and(is_deny_value)
        })
        .collect()
}

fn check_member_targets(ctx: &MemberGovCtx<'_>, findings: &mut Vec<HygieneFinding>) {
    let root_manifest = strip_windows_verbatim_prefix(ctx.paths.root.join("Cargo.toml"));
    for pkg in workspace_packages(ctx.metadata) {
        let pkg_manifest =
            strip_windows_verbatim_prefix(pkg.manifest_path.as_std_path().to_path_buf());
        let is_ws_lints = ctx.origin == RootLintsOrigin::Workspace;
        let is_hybrid_root_only = pkg_manifest == root_manifest && !is_ws_lints;
        if !is_hybrid_root_only
            && let Some(rel_manifest) = rel_slash(&ctx.paths.root, &pkg_manifest)
            && ctx.scope_files.is_none_or(|s| s.contains(&rel_manifest))
        {
            check_member_manifest_lints(
                &pkg_manifest,
                &rel_manifest,
                &RootLintFlags {
                    has_disallowed_macros: ctx.has_disallowed_macros,
                    uses_async: ctx.uses_async,
                    scope: ManifestScope::Workspace,
                },
                findings,
            );
        }
        let own_val = read_toml_value(&pkg_manifest);
        let inherits = own_val
            .as_ref()
            .and_then(|v| v.get("lints"))
            .and_then(|l| l.get("workspace"))
            .and_then(Value::as_bool)
            == Some(true);
        let eff_clippy = if (is_ws_lints && inherits) || is_hybrid_root_only {
            ctx.root_clippy
        } else {
            own_val
                .as_ref()
                .and_then(|v| v.get("lints"))
                .and_then(|l| l.get("clippy"))
                .and_then(Value::as_table)
        };
        let guards = missing_entry_guards(eff_clippy, ctx.has_disallowed_macros);
        let src_lbl = if is_ws_lints && inherits {
            "[workspace.lints]"
        } else {
            "[lints]"
        };
        for target in &pkg.targets {
            check_single_target(ctx, target, &guards, src_lbl, findings);
        }
    }
}

fn check_single_target(
    ctx: &MemberGovCtx<'_>,
    target: &cargo_metadata::Target,
    missing_root_guards: &[&str],
    src_lbl: &str,
    findings: &mut Vec<HygieneFinding>,
) {
    let is_lib = target.kind.iter().any(|k| {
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
    let is_bin = target.kind.iter().any(|k| matches!(k, TargetKind::Bin));
    if !is_lib && !is_bin {
        return;
    }
    let abs_src = strip_windows_verbatim_prefix(target.src_path.as_std_path().to_path_buf());
    let Some(rel_src) = rel_slash(&ctx.paths.root, &abs_src) else {
        return;
    };
    if ctx.scope_files.is_some_and(|s| !s.contains(&rel_src))
        || !ctx.graph.files.contains_key(&rel_src)
    {
        return;
    }
    let Ok(src) = std::fs::read_to_string(&abs_src) else {
        return;
    };
    if !missing_root_guards.is_empty() {
        let missing_entry: Vec<&str> = missing_root_guards
            .iter()
            .copied()
            .filter(|lint| !has_crate_deny_attr(&src, lint))
            .collect();
        if !missing_entry.is_empty() {
            let sym = missing_entry.join(",");
            let msg = format!(
                "entry target `{rel_src}` lacks `#![deny(...)]` guards missing from {src_lbl}: {sym}"
            );
            findings.push(simple_hyg("LINT-GOV-002", &rel_src, 1, sym, None, msg));
        }
    }
    if is_bin && let Ok(ast) = syn::parse_file(&src) {
        BinPanicVisitor {
            rel_path: &rel_src,
            findings,
        }
        .visit_file(&ast);
    }
}

fn read_toml_value(path: &std::path::Path) -> Option<Value> {
    toml::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn check_member_manifest_lints(
    abs_manifest: &std::path::Path,
    rel_manifest: &str,
    flags: &RootLintFlags,
    findings: &mut Vec<HygieneFinding>,
) {
    let Some(val) = read_toml_value(abs_manifest) else {
        return;
    };
    let lints = val.get("lints");
    if lints
        .and_then(|l| l.get("workspace"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return;
    }
    let rust_tbl = lints.and_then(|l| l.get("rust")).and_then(Value::as_table);
    let clippy_tbl = lints
        .and_then(|l| l.get("clippy"))
        .and_then(Value::as_table);
    let has = |t: Option<&toml::map::Map<String, Value>>, k: &str| {
        t.and_then(|m| m.get(k)).is_some_and(is_deny_value)
    };
    let mut missing = collect_missing_root_lints(rust_tbl, clippy_tbl, flags);
    if !(has(rust_tbl, "unsafe_code")
        || (has(rust_tbl, "unsafe_op_in_unsafe_fn")
            && has(clippy_tbl, "undocumented_unsafe_blocks")))
    {
        missing.push("unsafe_code");
    }
    if !missing.is_empty() {
        let joined = missing.join(",");
        let msg = format!(
            "member manifest `{rel_manifest}` does not inherit `[lints] workspace = true` and omits required lints: {joined}"
        );
        findings.push(simple_hyg(
            "LINT-GOV-002",
            rel_manifest,
            1,
            "lints.workspace".to_owned(),
            None,
            msg,
        ));
    }
}

fn is_deny_value(v: &Value) -> bool {
    let lvl = v
        .as_str()
        .or_else(|| v.as_table()?.get("level")?.as_str())
        .unwrap_or("");
    matches!(lvl, "deny" | "forbid")
}

fn has_crate_deny_attr(src: &str, lint: &str) -> bool {
    let Ok(ast) = syn::parse_file(src) else {
        return false;
    };
    let full = format!("clippy::{lint}");
    ast.attrs.iter().any(|attr| {
        let p = attr.path();
        if !matches!(attr.style, syn::AttrStyle::Inner(_))
            || (!p.is_ident("deny") && !p.is_ident("forbid"))
        {
            return false;
        }
        let mut matched = false;
        let _res = attr.parse_nested_meta(|meta| {
            let joined = meta
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            matched |= joined == full || joined == lint;
            if meta.input.peek(syn::Token![=]) {
                let _expr: syn::Expr = meta.value()?.parse()?;
            }
            Ok(())
        });
        matched
    })
}

struct BinPanicVisitor<'a> {
    rel_path: &'a str,
    findings: &'a mut Vec<HygieneFinding>,
}

impl<'ast> Visit<'ast> for BinPanicVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let is_test = match node {
            Item::Mod(m) => attrs_have_cfg_test(&m.attrs),
            Item::Fn(f) => attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr),
            Item::Impl(i) => attrs_have_cfg_test(&i.attrs),
            _ => false,
        };
        if is_test {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if (m == "unwrap" && node.args.is_empty()) || (m == "expect" && node.args.len() == 1) {
            self.findings.push(simple_hyg(
                "LINT-GOV-002",
                self.rel_path,
                node.method.span().start().line,
                format!(".{m}()"),
                None,
                format!(
                    "binary target `{}` calls `.{m}()` in production code",
                    self.rel_path
                ),
            ));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(last) = node.path.segments.last() {
            let ident = last.ident.to_string();
            if BIN_BAN_ASSERT_MACROS.contains(&ident.as_str()) {
                self.findings.push(simple_hyg(
                    "LINT-GOV-002",
                    self.rel_path,
                    last.ident.span().start().line,
                    format!("{ident}!"),
                    None,
                    format!(
                        "binary target `{}` invokes `{ident}!()` in production code",
                        self.rel_path
                    ),
                ));
            }
        }
        visit::visit_macro(self, node);
    }
}
