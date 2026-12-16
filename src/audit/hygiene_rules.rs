use std::collections::BTreeSet;

use cargo_metadata::{Metadata, TargetKind};
use walkdir::WalkDir;

use crate::graph::{AnalyzedFile, WorkspaceGraph};
use crate::policy::FileRole;
use crate::scip::ScipSymbolLookup;
use crate::workspace::{WorkspaceError, WorkspacePaths, path_to_slash_string, workspace_packages};

use super::hygiene::HygieneFinding;
use super::mod_index::WorkspaceModIndex;

pub(super) fn is_non_blocking_hygiene_kind(kind: &str) -> bool {
    matches!(
        kind,
        "file_bloat"
            | "HYG-TEST-ONLY-IMPORT-001"
            | "HYG-DEAD-UNDERSCORE-USE-001"
            | "HYG-UNUSED-PRIV-PARAM-001"
            | "HYG-HARNESS-ORPHAN-001"
    )
}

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
            rel_path,
            analyzed,
            &known_crates,
            ctx.mod_idx,
            ctx.scip_lookup,
            findings,
        );
    }
    if ctx.scope_files.is_none() {
        append_harness_orphans(paths, findings)?;
    }
    Ok(())
}

fn append_file_v61_hygiene(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    known_crates: &BTreeSet<String>,
    mod_idx: &WorkspaceModIndex<'_>,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
    findings: &mut Vec<HygieneFinding>,
) {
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

fn simple_hyg(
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
