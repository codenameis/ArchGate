use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::Metadata;

use crate::graph::WorkspaceGraph;
use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::arch::{self, ArchCheckInput};
use super::layout;

#[must_use]
pub fn resolve_file_packages(
    root: &Path,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
) -> BTreeMap<String, (String, String)> {
    let mut pkgs = layout::build_pkg_infos(root, metadata);
    let file_map = layout::map_files_to_packages(&mut pkgs, graph);
    let mut out = BTreeMap::new();
    for (rel, finfo) in file_map {
        if let Some(pkg) = pkgs.get(finfo.pkg_idx) {
            out.insert(rel, (pkg.name.clone(), finfo.mod_path));
        }
    }
    out
}

#[must_use]
pub fn check_rattle_dag_and_sccs(
    root: &Path,
    metadata: &Metadata,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<RattleDiagnostic> {
    let pol = cfg.to_boundaries_policy();
    let arch_diags = arch::check_arch_and_ddd(&ArchCheckInput {
        root,
        metadata,
        policy: &pol,
        graph,
        scope_files,
    });
    let mut out = Vec::new();
    for d in arch_diags {
        let (rule_id, fix) = if d.rule_id == "ARCH-002"
            || d.rule_id.starts_with("CYCLE")
            || d.rule_id.contains("SCC")
        {
            (
                "RG-DAG-002",
                "break dependency cycle between crates or modules",
            )
        } else if d.rule_id == "ARCH-001"
            && (d.message.contains("banned horizontal filename")
                || d.message.contains("ghost unlinked"))
        {
            continue;
        } else if d.rule_id == "ARCH-LEAK-001" {
            (
                "RG-LEAK-001",
                "hide forbidden or disallowed-zone type behind a domain abstraction or boundary error variant",
            )
        } else if d.rule_id.starts_with("ARCH-00")
            || d.rule_id.starts_with("ARCH-FORBID")
            || d.rule_id.starts_with("ARCH-DAG")
            || d.rule_id.starts_with("ARCH-UNOWNED")
            || d.rule_id.starts_with("DEP-")
            || d.rule_id.starts_with("FEAT-DAG")
        {
            (
                "RG-DAG-001",
                "respect unidirectional [[layers]] DAG or extract shared contract into lower layer",
            )
        } else {
            continue;
        };
        out.push(RattleDiagnostic {
            rule_id: rule_id.to_owned(),
            exit_code: RattleExitCode::ArchOrAntipattern.code(),
            file: d.file,
            line: d.line.max(1),
            col: 1,
            message: d.message,
            fix: fix.to_owned(),
        });
    }
    out
}
