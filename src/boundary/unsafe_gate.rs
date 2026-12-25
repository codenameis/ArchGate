use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use toml::{Table, Value};

use crate::graph::{UnsafeDocStatus, UnsafeUsageFact, WorkspaceGraph};
use crate::policy::{self, BoundariesPolicy, Diagnostic, FileRole, PolicyMode, Severity};

use super::layout::{FileNodeInfo, PkgInfo};

const STANDALONE_RUST_LINTS: [&str; 1] = ["unsafe_op_in_unsafe_fn"];

const STANDALONE_CLIPPY_LINTS: [&str; 3] = [
    "undocumented_unsafe_blocks",
    "multiple_unsafe_ops_per_block",
    "missing_safety_doc",
];

const REQUIRED_RUST_LINTS: [&str; 3] = [
    "unsafe_op_in_unsafe_fn",
    "unused_must_use",
    "unfulfilled_lint_expectations",
];

const REQUIRED_CLIPPY_LINTS: [&str; 13] = [
    "undocumented_unsafe_blocks",
    "multiple_unsafe_ops_per_block",
    "missing_safety_doc",
    "cast_ptr_alignment",
    "ptr_as_ptr",
    "allow_attributes",
    "allow_attributes_without_reason",
    "unwrap_used",
    "expect_used",
    "panic",
    "todo",
    "unimplemented",
    "unreachable",
];

pub(super) struct UnsafeGateInput<'a> {
    pub(super) root: &'a Path,
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) pkgs: &'a [PkgInfo],
    pub(super) file_map: &'a BTreeMap<String, FileNodeInfo>,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
}

pub(super) fn check_unsafe_isolation(
    input: &UnsafeGateInput<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let root_path = input.root.join("Cargo.toml");
    let root_manifest = if root_path.is_file() {
        match read_toml_table(&root_path) {
            Ok(t) => Some(t),
            Err(msg) => {
                push_unsafe_diag("Cargo.toml", 1, "manifest_unreadable", msg, diagnostics);
                None
            }
        }
    } else {
        None
    };
    check_pkg_unsafe_lints(input, root_manifest.as_ref(), diagnostics);
    check_prod_unsafe_usages(input, diagnostics);
}

fn check_pkg_unsafe_lints(
    input: &UnsafeGateInput<'_>,
    root_manifest: Option<&Table>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut dirty_pkgs = BTreeSet::new();
    if let Some(scope) = input.scope_files {
        for rel in scope {
            if let Some(finfo) = input.file_map.get(rel) {
                dirty_pkgs.insert(finfo.pkg_idx);
            }
        }
    }

    for (pkg_idx, pkg) in input.pkgs.iter().enumerate() {
        let manifest_rel = if pkg.rel_dir.is_empty() {
            "Cargo.toml".to_owned()
        } else {
            format!("{}/Cargo.toml", pkg.rel_dir)
        };
        let in_scope = input.scope_files.is_none_or(|scope| {
            dirty_pkgs.contains(&pkg_idx)
                || scope.contains(&manifest_rel)
                || scope.contains("Cargo.toml")
                || scope.contains("boundaries.toml")
        });
        if !in_scope {
            continue;
        }
        let table = match read_toml_table(&pkg.manifest_path) {
            Ok(t) => t,
            Err(msg) => {
                push_unsafe_diag(&manifest_rel, 1, "manifest_unreadable", msg, diagnostics);
                continue;
            }
        };
        PkgLintCtx {
            pkg_name: &pkg.name,
            manifest_rel: &manifest_rel,
            pkg_toml: &table,
            root_toml: root_manifest,
            policy: input.policy,
        }
        .validate(diagnostics);
    }
}

struct PkgLintCtx<'a> {
    pkg_name: &'a str,
    manifest_rel: &'a str,
    pkg_toml: &'a Table,
    root_toml: Option<&'a Table>,
    policy: &'a BoundariesPolicy,
}

impl PkgLintCtx<'_> {
    fn validate(&self, diagnostics: &mut Vec<Diagnostic>) {
        let allow_unsafe = self.policy.crate_allows_unsafe(self.pkg_name);
        let (rust_tbl, clippy_tbl) = resolve_lint_tables(self.pkg_toml, self.root_toml);
        if !allow_unsafe {
            if let Some(lvl) = rust_tbl.and_then(|t| lint_level(t, "unsafe_code"))
                && matches!(lvl, "allow" | "warn")
            {
                push_unsafe_diag(
                    self.manifest_rel,
                    1,
                    "relaxed_unsafe_code_lint",
                    format!(
                        "crate `{}` is not in an `allow_unsafe = true` zone and cannot set `lints.rust.unsafe_code = \"{lvl}\"`",
                        self.pkg_name
                    ),
                    diagnostics,
                );
            }
            if self.policy.policy_mode == PolicyMode::ZeroConfig {
                check_standalone_relaxed_lints(
                    self.pkg_name,
                    self.manifest_rel,
                    (rust_tbl, clippy_tbl),
                    diagnostics,
                );
            }
            return;
        }

        for lint in REQUIRED_RUST_LINTS {
            self.check_required_deny("rust", lint, rust_tbl, diagnostics);
        }
        for lint in REQUIRED_CLIPPY_LINTS {
            self.check_required_deny("clippy", lint, clippy_tbl, diagnostics);
        }
    }

    fn check_required_deny(
        &self,
        section: &str,
        lint: &str,
        tbl: Option<&Table>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        let is_denied = tbl
            .and_then(|t| lint_level(t, lint))
            .is_some_and(|lvl| matches!(lvl, "deny" | "forbid"));
        if !is_denied {
            push_unsafe_diag(
                self.manifest_rel,
                1,
                &format!("missing_lint:{section}.{lint}"),
                format!(
                    "`allow_unsafe = true` crate `{}` must declare `[lints.{section}] {lint} = \"deny\"`",
                    self.pkg_name
                ),
                diagnostics,
            );
        }
    }
}

fn check_standalone_relaxed_lints(
    pkg_name: &str,
    manifest_rel: &str,
    (rust_tbl, clippy_tbl): (Option<&Table>, Option<&Table>),
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (section, tbl, lints) in [
        ("rust", rust_tbl, STANDALONE_RUST_LINTS.as_slice()),
        ("clippy", clippy_tbl, STANDALONE_CLIPPY_LINTS.as_slice()),
    ] {
        for lint in lints {
            if let Some(lvl) = tbl.and_then(|t| lint_level(t, lint))
                && lvl == "allow"
            {
                push_unsafe_diag(
                    manifest_rel,
                    1,
                    &format!("relaxed_unsafe_lint:{section}.{lint}"),
                    format!(
                        "standalone crate `{pkg_name}` cannot weaken `[lints.{section}] {lint} = \"allow\"`"
                    ),
                    diagnostics,
                );
            }
        }
    }
}

fn check_prod_unsafe_usages(input: &UnsafeGateInput<'_>, diagnostics: &mut Vec<Diagnostic>) {
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod
            || analyzed.summary.unsafe_usages.is_empty()
            || input.scope_files.is_some_and(|s| !s.contains(rel_path))
        {
            continue;
        }
        let pkg_name = input
            .file_map
            .get(rel_path)
            .and_then(|fi| input.pkgs.get(fi.pkg_idx))
            .map(|p| p.name.as_str());
        if input.policy.policy_mode == PolicyMode::ZeroConfig {
            for usage in &analyzed.summary.unsafe_usages {
                check_standalone_unsafe_usage(rel_path, usage, diagnostics);
            }
            continue;
        }
        if pkg_name.is_some_and(|p| input.policy.crate_allows_unsafe(p)) {
            continue;
        }
        for usage in &analyzed.summary.unsafe_usages {
            let zone_label = pkg_name.unwrap_or("<unknown>");
            push_unsafe_diag(
                rel_path,
                usage.line.max(1),
                &format!("unsafe_usage:{}:{}", usage.kind, usage.symbol),
                format!(
                    "production `unsafe` ({} `{}`) forbidden outside `allow_unsafe = true` crate zones (crate `{zone_label}`)",
                    usage.kind, usage.symbol
                ),
                diagnostics,
            );
        }
    }
}

fn check_standalone_unsafe_usage(
    rel_path: &str,
    usage: &UnsafeUsageFact,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let line = usage.line.max(1);
    if usage.is_pub && matches!(usage.kind.as_str(), "unsafe_fn" | "unsafe_trait") {
        if usage.doc_status != UnsafeDocStatus::SafetyDocHeader {
            push_unsafe_diag(
                rel_path,
                line,
                &format!("missing_safety_doc:{}:{}", usage.kind, usage.symbol),
                format!(
                    "public `{}` `{}` requires a `# Safety` documentation section in standalone mode",
                    usage.kind, usage.symbol
                ),
                diagnostics,
            );
        }
    } else if usage.doc_status == UnsafeDocStatus::Missing {
        push_unsafe_diag(
            rel_path,
            line,
            &format!("unsafe_usage:{}:{}", usage.kind, usage.symbol),
            format!(
                "undocumented production `unsafe` ({} `{}`) requires a `// SAFETY:` comment in standalone mode",
                usage.kind, usage.symbol
            ),
            diagnostics,
        );
    }

    if usage.kind == "unsafe_block" && usage.unsafe_op_count > 1 {
        push_unsafe_diag(
            rel_path,
            line,
            &format!("multiple_unsafe_ops:{}", usage.symbol),
            format!(
                "`unsafe` block in `{}` contains {} unsafe operations (split into one op per documented block)",
                usage.symbol, usage.unsafe_op_count
            ),
            diagnostics,
        );
    }
    if usage.kind == "unsafe_fn" && usage.direct_unsafe_ops > 0 {
        push_unsafe_diag(
            rel_path,
            line,
            &format!("unsafe_op_in_unsafe_fn:{}", usage.symbol),
            format!(
                "`unsafe fn {}` performs {} unsafe operation(s) without an inner documented `unsafe {{ ... }}` block",
                usage.symbol, usage.direct_unsafe_ops
            ),
            diagnostics,
        );
    }
}

fn push_unsafe_diag(
    file: &str,
    line: usize,
    subkind: &str,
    message: String,
    diagnostics: &mut Vec<Diagnostic>,
) {
    diagnostics.push(Diagnostic {
        rule_id: "ARCH-UNSAFE-001".to_owned(),
        severity: Severity::Error,
        file: file.to_owned(),
        line,
        message,
        baseline_key: Some(policy::boundary_key("ARCH-UNSAFE-001", subkind, file)),
    });
}

fn read_toml_table(path: &Path) -> Result<Table, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    toml::from_str::<Table>(&raw)
        .map_err(|err| format!("invalid TOML in `{}`: {err}", path.display()))
}

fn resolve_lint_tables<'a>(
    pkg_toml: &'a Table,
    root_toml: Option<&'a Table>,
) -> (Option<&'a Table>, Option<&'a Table>) {
    let pkg_lints = pkg_toml.get("lints").and_then(Value::as_table);
    let inherits_ws = pkg_lints
        .and_then(|l| l.get("workspace"))
        .and_then(Value::as_bool)
        == Some(true);
    let base = if inherits_ws {
        root_toml
            .and_then(|r| r.get("workspace"))
            .and_then(Value::as_table)
            .and_then(|w| w.get("lints"))
            .and_then(Value::as_table)
    } else {
        pkg_lints
    };
    let rust = base.and_then(|b| b.get("rust")).and_then(Value::as_table);
    let clippy = base.and_then(|b| b.get("clippy")).and_then(Value::as_table);
    (rust, clippy)
}

fn lint_level<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    match table.get(key)? {
        Value::String(s) => Some(s.as_str()),
        Value::Table(t) => t.get("level").and_then(Value::as_str),
        _ => None,
    }
}
