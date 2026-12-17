use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::{DependencyKind, Metadata, Package, TargetKind};
use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;
use serde::Serialize;

use crate::graph::{self, WorkspaceGraph};
use crate::policy::{FileRole, NetworkMode, ZoneConfig, ZoneProfile};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{
    WorkspaceDepIndex, WorkspacePaths, path_to_slash_string, strip_windows_verbatim_prefix,
    workspace_packages,
};

use super::AuditError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InferGranularity {
    #[default]
    Auto,
    Crate,
    Module,
}

impl InferGranularity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Crate => "crate",
            Self::Module => "module",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InferOptions {
    pub granularity: InferGranularity,
    pub git_mode: GitMode,
    pub network: NetworkMode,
}

impl Default for InferOptions {
    fn default() -> Self {
        Self {
            granularity: InferGranularity::Auto,
            git_mode: GitMode::Auto,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InferReport {
    pub granularity: String,
    pub zones: Vec<ZoneConfig>,
    pub cycles: Vec<Vec<String>>,
    pub toml: String,
}

#[derive(Debug, Clone, Default)]
pub(super) struct UnitGraph {
    pub(super) granularity: InferGranularity,
    pub(super) unit_names: BTreeSet<String>,
    pub(super) edges: BTreeMap<String, BTreeSet<String>>,
    pub(super) crate_names: BTreeSet<String>,
    pub(super) module_names: BTreeSet<String>,
    pub(super) root_pkg_name: String,
    app_shells: BTreeSet<String>,
    unsafe_units: BTreeSet<String>,
}

pub fn run_infer(paths: &WorkspacePaths, opts: &InferOptions) -> Result<InferReport, AuditError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)?;
    let unit_graph = extract_unit_graph(&paths.root, &ctx, &graph, opts.granularity);
    Ok(build_infer_report(&unit_graph))
}

pub(super) fn extract_unit_graph(
    root: &Path,
    ctx: &WorkspaceContext,
    graph: &WorkspaceGraph,
    requested: InferGranularity,
) -> UnitGraph {
    let pkgs = workspace_packages(&ctx.metadata);
    let crate_names: BTreeSet<String> = pkgs.iter().map(|p| p.name.as_str().to_owned()).collect();
    let root_pkg_name = pkgs
        .first()
        .map_or_else(String::new, |p| p.name.as_str().to_owned());
    let module_names: BTreeSet<String> = graph
        .files
        .iter()
        .filter(|(_, a)| a.role == FileRole::Prod)
        .filter_map(|(rel, _)| extract_src_top_component(rel))
        .filter(|comp| comp != "lib")
        .collect();
    let granularity = match requested {
        InferGranularity::Auto if pkgs.len() > 1 => InferGranularity::Crate,
        InferGranularity::Auto => InferGranularity::Module,
        other => other,
    };
    let root_ident = root_pkg_name.replace('-', "_");
    let mut ug = UnitGraph {
        granularity,
        crate_names,
        module_names,
        root_pkg_name,
        ..UnitGraph::default()
    };
    match granularity {
        InferGranularity::Crate => extract_crate_units(root, &ctx.metadata, graph, &mut ug),
        InferGranularity::Module | InferGranularity::Auto => {
            extract_module_units(graph, &root_ident, &mut ug);
        }
    }
    ug
}

fn extract_crate_units(root: &Path, meta: &Metadata, graph: &WorkspaceGraph, ug: &mut UnitGraph) {
    let dep_index = WorkspaceDepIndex::new(meta);
    let pkg_dirs = pkg_rel_dirs_from_pkgs(root, dep_index.packages());
    for (rel, a) in &graph.files {
        if a.role == FileRole::Prod
            && !a.summary.unsafe_usages.is_empty()
            && let Some(pkg) = match_pkg_for_file(&pkg_dirs, rel)
        {
            ug.unsafe_units.insert(pkg);
        }
    }
    for &pkg in dep_index.packages() {
        let name = pkg.name.as_str().to_owned();
        let has_lib = pkg
            .targets
            .iter()
            .flat_map(|t| &t.kind)
            .any(|k| matches!(k, TargetKind::Lib | TargetKind::ProcMacro));
        ug.unit_names.insert(name.clone());
        if !has_lib {
            ug.app_shells.insert(name.clone());
        }
        let dsts = pkg
            .dependencies
            .iter()
            .filter(|d| !matches!(d.kind, DependencyKind::Development))
            .filter_map(|dep| dep_index.resolve(dep))
            .map(|dst| dst.name.as_str().to_owned())
            .filter(|dst| dst != &name)
            .collect();
        ug.edges.insert(name, dsts);
    }
}

fn extract_module_units(graph: &WorkspaceGraph, root_ident: &str, ug: &mut UnitGraph) {
    for (rel, analyzed) in graph.files.iter().filter(|(_, a)| a.role == FileRole::Prod) {
        let Some(comp) = extract_src_top_component(rel).filter(|c| c != "lib") else {
            continue;
        };
        let s = &analyzed.summary;
        ug.unit_names.insert(comp.clone());
        if comp == "main" {
            ug.app_shells.insert(comp.clone());
        }
        if !s.unsafe_usages.is_empty() {
            ug.unsafe_units.insert(comp.clone());
        }
        let mods: BTreeSet<&str> = s
            .mod_decls
            .iter()
            .filter(|d| !d.is_cfg_test)
            .map(|d| d.name.as_str())
            .collect();
        let edge_set = ug.edges.entry(comp.clone()).or_default();
        for ue in s.use_edges.iter().filter(|u| !u.in_test_context) {
            let Some(first) = ue.segments.first().map(String::as_str) else {
                continue;
            };
            let dst = if first == "crate" || first == root_ident {
                ue.segments.get(1).filter(|s| s.as_str() != "self").cloned()
            } else if !(first == "super" && comp == "main") && mods.contains(first) {
                Some(comp.clone())
            } else {
                None
            };
            if let Some(target) = dst
                && target != comp
                && target != "lib"
            {
                edge_set.insert(target);
            }
        }
    }
    for dsts in ug.edges.values_mut() {
        dsts.retain(|d| ug.unit_names.contains(d));
    }
}

fn build_infer_report(ug: &UnitGraph) -> InferReport {
    let names: Vec<String> = ug.unit_names.iter().cloned().collect();
    let idx_of: BTreeMap<_, _> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let mut pg = DiGraph::<usize, ()>::new();
    let nidx: Vec<_> = (0..names.len()).map(|i| pg.add_node(i)).collect();
    for (src, dsts) in &ug.edges {
        let Some(&u) = idx_of.get(src.as_str()) else {
            continue;
        };
        for dst in dsts {
            if let Some(&v) = idx_of.get(dst.as_str())
                && u != v
                && let (Some(&nu), Some(&nv)) = (nidx.get(u), nidx.get(v))
            {
                pg.add_edge(nu, nv, ());
            }
        }
    }
    let sccs = tarjan_scc(&pg);
    let (mut scc_of, mut cycles) = (vec![0usize; names.len()], Vec::new());
    for (scc_id, comp) in sccs.iter().enumerate() {
        let mut cyc = Vec::new();
        for &orig in comp.iter().filter_map(|nx| pg.node_weight(*nx)) {
            if let Some(slot) = scc_of.get_mut(orig) {
                *slot = scc_id;
            }
            if let Some(name) = names.get(orig) {
                cyc.push(name.clone());
            }
        }
        if cyc.len() > 1 {
            cyc.sort();
            cycles.push(cyc);
        }
    }
    cycles.sort();
    let scc_levels = compute_scc_levels(&pg, &scc_of, sccs.len());
    let zones = build_zones(ug, &names, &scc_of, &scc_levels);
    let toml = render_toml(ug.granularity, &zones, &cycles);
    InferReport {
        granularity: ug.granularity.as_str().to_owned(),
        zones,
        cycles,
        toml,
    }
}

fn compute_scc_levels(pg: &DiGraph<usize, ()>, scc_of: &[usize], scc_count: usize) -> Vec<usize> {
    let mut dag: Vec<Vec<usize>> = vec![Vec::new(); scc_count];
    for (u, v) in pg.edge_indices().filter_map(|e| pg.edge_endpoints(e)) {
        if let (Some(&wu), Some(&wv)) = (pg.node_weight(u), pg.node_weight(v))
            && let (Some(&su), Some(&sv)) = (scc_of.get(wu), scc_of.get(wv))
            && su != sv
            && let Some(children) = dag.get_mut(su)
            && !children.contains(&sv)
        {
            children.push(sv);
        }
    }
    let mut levels = vec![0usize; scc_count];
    for _ in 0..scc_count {
        let mut changed = false;
        for (su, children) in dag.iter().enumerate() {
            let max_c = children
                .iter()
                .filter_map(|&sv| levels.get(sv))
                .copied()
                .max();
            if let Some(m) = max_c
                && let Some(slot) = levels.get_mut(su)
                && m + 1 > *slot
            {
                *slot = m + 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    levels
}

fn build_zones(ug: &UnitGraph, names: &[String], scc: &[usize], lvs: &[usize]) -> Vec<ZoneConfig> {
    let is_crate = ug.granularity == InferGranularity::Crate;
    let mut buckets: BTreeMap<(usize, u8), Vec<String>> = BTreeMap::new();
    for (i, name) in names.iter().enumerate() {
        let lv = scc.get(i).and_then(|&s| lvs.get(s)).copied().unwrap_or(0);
        let mut rank = u8::from(ug.app_shells.contains(name));
        if is_crate && ug.unsafe_units.contains(name) {
            rank = 2;
        }
        buckets.entry((lv, rank)).or_default().push(name.clone());
    }
    let (mut zone_of, mut raw) = (BTreeMap::new(), Vec::new());
    for ((lv, rank), members) in buckets {
        let zn = match (lv, rank) {
            (_, 2) => format!("L{lv}_unsafe"),
            (_, 1) => format!("L{lv}_shell"),
            (0, _) => "L0_core".to_owned(),
            _ => format!("L{lv}_layer"),
        };
        for m in &members {
            zone_of.insert(m.clone(), zn.clone());
        }
        raw.push((rank, zn, members));
    }
    raw.into_iter()
        .map(|(rank, name, mut mems)| {
            mems.sort();
            let (mut allow_deps, mut intra) = (BTreeSet::new(), false);
            for m in &mems {
                for d in ug.edges.get(m).into_iter().flatten() {
                    if let Some(dz) = zone_of.get(d) {
                        if dz == &name {
                            intra |= d != m;
                        } else {
                            allow_deps.insert(dz.clone());
                        }
                    }
                }
            }
            let profile = if rank == 1 {
                ZoneProfile::AppShell
            } else {
                ZoneProfile::Application
            };
            let (modules, crates) = if is_crate {
                (Vec::new(), mems)
            } else {
                (mems, Vec::new())
            };
            ZoneConfig {
                name,
                profile,
                modules,
                crates,
                allow_depends_on: allow_deps.into_iter().collect(),
                forbid_crates: Vec::new(),
                allow_intra_zone: intra,
                allow_unsafe: rank == 2 && is_crate,
            }
        })
        .collect()
}

fn render_toml(g: InferGranularity, zones: &[ZoneConfig], cycles: &[Vec<String>]) -> String {
    let fmt_list = |xs: &[String]| match xs {
        [] => "[]".to_owned(),
        _ => format!("[\"{}\"]", xs.join("\", \"")),
    };
    let g = g.as_str();
    let mut lines = vec![format!(
        "# Auto-inferred by `archgate infer` (granularity = {g})"
    )];
    if !cycles.is_empty() {
        lines.push(format!("# Detected cycles: {}", cycles.len()));
        lines.extend(cycles.iter().map(|c| format!("#   - {}", c.join(" <-> "))));
    }
    lines.extend(["allow_prelude_glob = true".to_owned(), String::new()]);
    for z in zones {
        let prof = match z.profile {
            ZoneProfile::Application => "application",
            ZoneProfile::AppShell => "app_shell",
            ZoneProfile::DomainModel => "domain_model",
        };
        lines.extend([
            "[[zones]]".to_owned(),
            format!("name = \"{}\"", z.name),
            format!("profile = \"{prof}\""),
        ]);
        if !z.crates.is_empty() {
            lines.push(format!("crates = {}", fmt_list(&z.crates)));
        }
        if !z.modules.is_empty() {
            lines.push(format!("modules = {}", fmt_list(&z.modules)));
        }
        let deps = fmt_list(&z.allow_depends_on);
        lines.push(format!("allow_depends_on = {deps}"));
        lines.push(format!("allow_intra_zone = {}", z.allow_intra_zone));
        if z.allow_unsafe {
            lines.push("allow_unsafe = true".to_owned());
        }
        lines.push(String::new());
    }
    format!("{}\n", lines.join("\n"))
}

pub(super) fn collect_pkg_rel_dirs(root: &Path, metadata: &Metadata) -> Vec<(String, String)> {
    pkg_rel_dirs_from_pkgs(root, &workspace_packages(metadata))
}

fn pkg_rel_dirs_from_pkgs(root: &Path, pkgs: &[&Package]) -> Vec<(String, String)> {
    pkgs.iter()
        .map(|pkg| {
            let mp = strip_windows_verbatim_prefix(pkg.manifest_path.as_std_path().to_path_buf());
            let dir = mp.parent().unwrap_or(root);
            let rel = dir
                .strip_prefix(root)
                .ok()
                .and_then(|p| path_to_slash_string(p).ok())
                .unwrap_or_default();
            (rel, pkg.name.as_str().to_owned())
        })
        .collect()
}

pub(super) fn match_pkg_for_file(pkg_dirs: &[(String, String)], rel_path: &str) -> Option<String> {
    let norm = crate::policy::normalize_rel_path(rel_path);
    let ok = |rd: &str| rd.is_empty() || norm.strip_prefix(rd).is_some_and(|r| r.starts_with('/'));
    pkg_dirs
        .iter()
        .filter(|(rd, _)| ok(rd))
        .max_by_key(|(rd, _)| rd.len())
        .map(|(_, n)| n.clone())
}

pub(super) fn extract_src_top_component(rel_path: &str) -> Option<String> {
    let norm = crate::policy::normalize_rel_path(rel_path);
    let after = norm
        .split_once("/src/")
        .map(|(_, r)| r)
        .or_else(|| norm.strip_prefix("src/"))?;
    let t = after.strip_suffix(".rs").unwrap_or(after);
    let m = t.strip_suffix("/mod").unwrap_or(t);
    m.split('/').next().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    #[test]
    fn infer_builds_parseable_layered_dag_and_isolates_unsafe_crates() {
        use super::{InferGranularity, InferOptions, run_infer};
        use crate::policy::parse_boundaries_toml;
        use crate::vcs::GitMode;
        use crate::workspace::WorkspacePaths;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let write = |rel: &str, body: &str| {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/base\", \"crates/simd\", \"crates/app\"]\nresolver = \"2\"\n",
        );
        write(
            "crates/base/Cargo.toml",
            "[package]\nname = \"base\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write("crates/base/src/lib.rs", "pub fn val() -> i32 { 1 }\n");
        write(
            "crates/simd/Cargo.toml",
            "[package]\nname = \"simd\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nbase = { path = \"../base\" }\n",
        );
        write(
            "crates/simd/src/lib.rs",
            "pub unsafe fn raw() -> i32 { unsafe { base::val() } }\n",
        );
        write(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsimd = { path = \"../simd\" }\n",
        );
        write(
            "crates/app/src/main.rs",
            "fn main() { let _ = unsafe { simd::raw() }; }\n",
        );

        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let rep = run_infer(
            &paths,
            &InferOptions {
                granularity: InferGranularity::Auto,
                git_mode: GitMode::Off,
                ..InferOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep.granularity, "crate");
        assert_eq!(rep.cycles.len(), 0);

        let parsed = parse_boundaries_toml(&rep.toml).unwrap();
        assert!(parsed.zones.iter().any(|z| z.crates == vec!["base"]));
        let unsafe_zone = parsed
            .zones
            .iter()
            .find(|z| z.crates == vec!["simd"])
            .unwrap();
        assert!(unsafe_zone.allow_unsafe);
        assert!(unsafe_zone.allow_depends_on.iter().any(|d| d == "L0_core"));
    }
}
