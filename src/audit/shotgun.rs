use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::Metadata;

use crate::git_history::{
    GitHistoryError, GitHistoryOptions, GitHistoryReport, collect_fn_hotspots_with_vcs,
};
use crate::graph::{AnalyzedFile, WorkspaceGraph};
use crate::policy::{FileRole, Severity};
use crate::vcs::VcsBackend;
use crate::workspace::{self, WorkspacePaths, strip_windows_verbatim_prefix};

const MIN_COCHANGE_PAIR: usize = 3;
const MIN_CHURN_HUB_COMMITS: usize = 5;
const MIN_CHURN_HUB_NEIGHBORS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HotFnEntry {
    pub file: String,
    pub function: String,
    pub start_line: usize,
    pub end_line: usize,
    pub commit_count: usize,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ShotgunFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub score: f64,
    #[serde(skip_serializing)]
    pub score_tenths: u32,
    pub files: Vec<String>,
    pub co_change_count: usize,
    pub hot_fns: Vec<HotFnEntry>,
}

pub(super) fn analyze_shotgun(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
    history: &GitHistoryReport,
    coh003_pairs: &BTreeSet<(String, String)>,
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<ShotgunFinding> {
    if history.file_churn.is_empty() {
        return Vec::new();
    }

    let static_edges = build_static_file_edges(&paths.root, metadata, graph);
    let mut findings = Vec::new();
    let mut non_sibling_neighbors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pair in &history.co_changes {
        let a_prod = is_prod_file(graph, &pair.file_a);
        let b_prod = is_prod_file(graph, &pair.file_b);
        if !a_prod || !b_prod || workspace::is_same_component_pair(&pair.file_a, &pair.file_b) {
            continue;
        }
        non_sibling_neighbors
            .entry(pair.file_a.clone())
            .or_default()
            .insert(pair.file_b.clone());
        non_sibling_neighbors
            .entry(pair.file_b.clone())
            .or_default()
            .insert(pair.file_a.clone());

        if pair.co_change_count < MIN_COCHANGE_PAIR
            || scope_files
                .is_some_and(|scope| !scope.contains(&pair.file_a) && !scope.contains(&pair.file_b))
        {
            continue;
        }
        let ordered = ordered_pair(&pair.file_a, &pair.file_b);
        let linked = static_edges.contains(&ordered);
        let has_coh003 = coh003_pairs.contains(&ordered);
        let count_u32 = u32::try_from(pair.co_change_count).unwrap_or(u32::MAX);

        let (rule_id, weight_tenths) = if linked {
            ("SHOTGUN-BOUNDARY", if has_coh003 { 40 } else { 20 })
        } else {
            ("SHOTGUN-HIDDEN", 25)
        };
        let score_tenths = count_u32.saturating_mul(weight_tenths);
        findings.push(ShotgunFinding {
            rule_id: rule_id.to_owned(),
            severity: Severity::Warning,
            score: f64::from(score_tenths) / 10.0,
            score_tenths,
            files: vec![pair.file_a.clone(), pair.file_b.clone()],
            co_change_count: pair.co_change_count,
            hot_fns: Vec::new(),
        });
    }

    for (file, &churn) in &history.file_churn {
        if !is_prod_file(graph, file)
            || churn < MIN_CHURN_HUB_COMMITS
            || scope_files.is_some_and(|scope| !scope.contains(file))
        {
            continue;
        }
        let neighbor_count = non_sibling_neighbors.get(file).map_or(0, BTreeSet::len);
        if neighbor_count >= MIN_CHURN_HUB_NEIGHBORS {
            let score_tenths = u32::try_from(churn).unwrap_or(u32::MAX).saturating_mul(15);
            findings.push(ShotgunFinding {
                rule_id: "CHURN-HUB".to_owned(),
                severity: Severity::Warning,
                score: f64::from(score_tenths) / 10.0,
                score_tenths,
                files: vec![file.clone()],
                co_change_count: neighbor_count,
                hot_fns: Vec::new(),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.score_tenths
            .cmp(&a.score_tenths)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.files.cmp(&b.files))
    });
    findings
}

pub(super) fn attach_hot_fns(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    findings: &mut [ShotgunFinding],
    hist_opts: &GitHistoryOptions,
) -> Result<(), GitHistoryError> {
    let mut candidate_files = Vec::new();
    let mut seen = BTreeSet::new();
    for f in findings.iter() {
        for rel in &f.files {
            if seen.insert(rel.clone()) {
                candidate_files.push(rel.clone());
            }
        }
    }
    if candidate_files.is_empty() {
        return Ok(());
    }

    let hotspots = collect_fn_hotspots_with_vcs(paths, vcs, &candidate_files, hist_opts)?;
    for f in findings.iter_mut() {
        for hs in &hotspots {
            if f.files.contains(&hs.file) {
                f.hot_fns.push(HotFnEntry {
                    file: hs.file.clone(),
                    function: hs.function.clone(),
                    start_line: hs.start_line,
                    end_line: hs.end_line,
                    commit_count: hs.commit_count,
                });
            }
        }
    }
    Ok(())
}

fn build_static_file_edges(
    root: &Path,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
) -> BTreeSet<(String, String)> {
    let mut edges = BTreeSet::new();
    let pkg_roots = discover_src_prefixes(root, metadata);
    let mut by_pkg_comp: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for target_rel in graph.files.keys() {
        let key = (
            pkg_prefix_for_file(target_rel, &pkg_roots),
            top_component_name(target_rel),
        );
        by_pkg_comp
            .entry(key)
            .or_default()
            .push(target_rel.as_str());
    }

    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        link_mod_decl_edges(rel_path, analyzed, graph, &mut edges);
        let src_prefix = pkg_prefix_for_file(rel_path, &pkg_roots);
        for use_edge in &analyzed.summary.use_edges {
            if use_edge.in_test_context || use_edge.segments.is_empty() {
                continue;
            }
            if use_edge.root_segment == "crate"
                && let Some(comp) = use_edge.segments.get(1)
                && let Some(targets) = by_pkg_comp.get(&(src_prefix, comp.as_str()))
            {
                for &target_rel in targets {
                    if target_rel != rel_path {
                        edges.insert(ordered_pair(rel_path, target_rel));
                    }
                }
            }
        }
    }
    edges
}

fn link_mod_decl_edges(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    graph: &WorkspaceGraph,
    edges: &mut BTreeSet<(String, String)>,
) {
    let base_dir = if let Some(prefix) = rel_path.strip_suffix(".rs") {
        if prefix.ends_with("/lib") || prefix.ends_with("/main") {
            prefix
                .rsplit_once('/')
                .map_or("", |(dir, _)| dir)
                .to_owned()
        } else {
            prefix.to_owned()
        }
    } else {
        String::new()
    };

    for decl in &analyzed.summary.mod_decls {
        if decl.is_cfg_test || decl.is_inline {
            continue;
        }
        let child = if base_dir.is_empty() {
            format!("{}.rs", decl.name)
        } else {
            format!("{base_dir}/{}.rs", decl.name)
        };
        if graph.files.contains_key(&child) {
            edges.insert(ordered_pair(rel_path, &child));
        }
    }
}

fn discover_src_prefixes(root: &Path, metadata: &Metadata) -> Vec<String> {
    workspace::workspace_packages(metadata)
        .into_iter()
        .filter_map(|pkg| {
            let dir = strip_windows_verbatim_prefix(
                pkg.manifest_path.parent()?.as_std_path().to_path_buf(),
            );
            let rel = dir.strip_prefix(root).ok()?;
            Some(workspace::normalize_rel_path(&rel.to_string_lossy()))
        })
        .collect()
}

fn pkg_prefix_for_file<'a>(rel_path: &str, prefixes: &'a [String]) -> &'a str {
    prefixes
        .iter()
        .filter(|p| !p.is_empty() && rel_path.starts_with(&format!("{p}/")))
        .max_by_key(|p| p.len())
        .map_or("", String::as_str)
}

fn top_component_name(rel_path: &str) -> &str {
    let after_src = if let Some((_, tail)) = rel_path.split_once("/src/") {
        tail
    } else if let Some(tail) = rel_path.strip_prefix("src/") {
        tail
    } else {
        return "";
    };
    let first = after_src.split('/').next().unwrap_or("");
    first.strip_suffix(".rs").unwrap_or(first)
}

fn is_prod_file(graph: &WorkspaceGraph, rel: &str) -> bool {
    graph
        .files
        .get(rel)
        .is_some_and(|f| f.role == FileRole::Prod)
}

fn ordered_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_owned(), b.to_owned())
    } else {
        (b.to_owned(), a.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::analyze_shotgun;
    use crate::git_history::{CoChangePair, GitHistoryReport, GitHistoryStatus};
    use crate::graph::analyze_workspace;
    use crate::policy::NetworkMode;
    use crate::workspace::{WorkspacePaths, load_workspace_metadata};
    use std::collections::{BTreeMap, BTreeSet};
    use tempfile::TempDir;

    #[test]
    fn shotgun_touched_only_filters_to_scoped_pairs_and_hubs() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"sg\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub mod c;\npub mod d;\n",
        )
        .unwrap();
        for f in ["src/a.rs", "src/b.rs", "src/c.rs", "src/d.rs"] {
            std::fs::write(tmp.path().join(f), "pub fn x() {}\n").unwrap();
        }
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let meta = load_workspace_metadata(&paths.root, NetworkMode::Online).unwrap();
        let graph = analyze_workspace(&paths).unwrap();
        let history = GitHistoryReport {
            status: GitHistoryStatus::Available,
            file_churn: BTreeMap::from([
                ("src/a.rs".to_owned(), 6),
                ("src/c.rs".to_owned(), 6),
                ("src/d.rs".to_owned(), 1),
            ]),
            co_changes: vec![
                CoChangePair {
                    file_a: "src/a.rs".to_owned(),
                    file_b: "src/b.rs".to_owned(),
                    co_change_count: 3,
                },
                CoChangePair {
                    file_a: "src/c.rs".to_owned(),
                    file_b: "src/d.rs".to_owned(),
                    co_change_count: 3,
                },
                CoChangePair {
                    file_a: "src/a.rs".to_owned(),
                    file_b: "src/c.rs".to_owned(),
                    co_change_count: 1,
                },
                CoChangePair {
                    file_a: "src/a.rs".to_owned(),
                    file_b: "src/d.rs".to_owned(),
                    co_change_count: 1,
                },
                CoChangePair {
                    file_a: "src/b.rs".to_owned(),
                    file_b: "src/c.rs".to_owned(),
                    co_change_count: 1,
                },
            ],
            skipped_bulk_commits: 0,
        };
        let scope = BTreeSet::from(["src/a.rs".to_owned()]);
        let scoped = analyze_shotgun(
            &paths,
            &meta,
            &graph,
            &history,
            &BTreeSet::new(),
            Some(&scope),
        );
        assert!(
            scoped
                .iter()
                .all(|f| f.files.iter().any(|p| p == "src/a.rs"))
        );
        assert_ne!(scoped.len(), 0);
    }
}
