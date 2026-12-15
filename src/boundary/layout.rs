use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cargo_metadata::{Metadata, PackageId};

use crate::graph::WorkspaceGraph;
use crate::policy::{BoundariesPolicy, ModDecl, ZoneConfig};
use crate::workspace::{path_to_slash_string, strip_windows_verbatim_prefix};

#[derive(Debug, Clone)]
pub(super) struct PkgInfo {
    pub(super) name: String,
    pub(super) crate_ident: String,
    rel_dir: String,
    pub(super) manifest_abs: String,
    pub(super) known_mods: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(super) struct FileNodeInfo {
    pub(super) pkg_idx: usize,
    pub(super) mod_path: String,
    pub(super) top_component: String,
    pub(super) is_src_file: bool,
}

pub(super) struct ModuleGraphEdge {
    pub(super) from_mod: String,
    pub(super) to_mod: String,
    pub(super) weight: usize,
    pub(super) from_file: String,
    pub(super) line: usize,
}

pub(super) fn build_pkg_infos(root: &Path, metadata: &Metadata) -> Vec<PkgInfo> {
    let ws_ids: BTreeSet<&PackageId> = metadata.workspace_members.iter().collect();
    let mut pkgs = Vec::new();
    for pkg in &metadata.packages {
        if !ws_ids.contains(&pkg.id) {
            continue;
        }
        let manifest_dir = strip_windows_verbatim_prefix(
            pkg.manifest_path
                .parent()
                .map_or_else(|| root.to_path_buf(), |p| p.as_std_path().to_path_buf()),
        );
        let rel_dir = manifest_dir
            .strip_prefix(root)
            .ok()
            .map(path_to_slash_string)
            .transpose()
            .ok()
            .flatten()
            .unwrap_or_default();
        let name = pkg.name.as_str().to_owned();
        let crate_ident = name.replace('-', "_");
        pkgs.push(PkgInfo {
            name,
            crate_ident,
            rel_dir,
            manifest_abs: manifest_dir.to_string_lossy().replace('\\', "/"),
            known_mods: BTreeSet::new(),
        });
    }
    pkgs
}

pub(super) fn map_files_to_packages(
    pkgs: &mut [PkgInfo],
    graph: &WorkspaceGraph,
) -> BTreeMap<String, FileNodeInfo> {
    let mut map = BTreeMap::new();
    for rel_path in graph.files.keys() {
        let mut best: Option<(usize, usize)> = None;
        for (idx, pkg) in pkgs.iter().enumerate() {
            let matches = pkg.rel_dir.is_empty()
                || rel_path
                    .strip_prefix(pkg.rel_dir.as_str())
                    .is_some_and(|rest| rest.starts_with('/'));
            if matches && best.is_none_or(|(best_len, _)| pkg.rel_dir.len() >= best_len) {
                best = Some((pkg.rel_dir.len(), idx));
            }
        }
        let Some((_, pkg_idx)) = best else {
            continue;
        };
        let Some(pkg_dir) = pkgs.get(pkg_idx).map(|p| p.rel_dir.clone()) else {
            continue;
        };
        let rel_in_pkg = if pkg_dir.is_empty() {
            rel_path.as_str()
        } else {
            rel_path
                .strip_prefix(pkg_dir.as_str())
                .and_then(|r| r.strip_prefix('/'))
                .unwrap_or(rel_path)
        };
        if let Some(src_rel) = rel_in_pkg.strip_prefix("src/") {
            let trimmed = src_rel.strip_suffix(".rs").unwrap_or(src_rel);
            let mod_path = trimmed
                .strip_suffix("/mod")
                .unwrap_or(trimmed)
                .replace('/', "::");
            let top_component = mod_path.split("::").next().unwrap_or(&mod_path).to_owned();
            if let Some(pkg) = pkgs.get_mut(pkg_idx) {
                pkg.known_mods.insert(mod_path.clone());
            }
            map.insert(
                rel_path.clone(),
                FileNodeInfo {
                    pkg_idx,
                    mod_path,
                    top_component,
                    is_src_file: true,
                },
            );
        } else {
            map.insert(
                rel_path.clone(),
                FileNodeInfo {
                    pkg_idx,
                    mod_path: String::new(),
                    top_component: "tests".to_owned(),
                    is_src_file: false,
                },
            );
        }
    }
    map
}

pub(super) fn collect_mod_edges(
    finfo: &FileNodeInfo,
    decls: &[ModDecl],
    rel_path: &str,
    known_mods: &BTreeSet<String>,
    edges: &mut Vec<ModuleGraphEdge>,
) {
    if finfo.mod_path == "lib" || finfo.mod_path == "main" {
        return;
    }
    for decl in decls {
        if decl.is_cfg_test || decl.is_inline {
            continue;
        }
        let child_mod = format!("{}::{}", finfo.mod_path, decl.name);
        if known_mods.contains(&child_mod) {
            edges.push(ModuleGraphEdge {
                from_mod: finfo.mod_path.clone(),
                to_mod: child_mod,
                weight: 10,
                from_file: rel_path.to_owned(),
                line: 1,
            });
        }
    }
}

pub(super) fn resolve_same_crate_mod(
    finfo: &FileNodeInfo,
    pkg: &PkgInfo,
    direct_mods: &BTreeSet<&str>,
    raw_segments: &[String],
) -> Option<String> {
    let mut segs = raw_segments;
    if segs.last().map(String::as_str) == Some("self") {
        segs = segs.get(..segs.len().saturating_sub(1))?;
    }
    let first = segs.first().map(String::as_str)?;
    let candidate_parts: Vec<String> = if first == "crate" || first == pkg.crate_ident {
        segs.get(1..).unwrap_or(&[]).to_vec()
    } else if first == "super" {
        let mut base: Vec<String> = finfo.mod_path.split("::").map(str::to_owned).collect();
        let mut rest_idx = 0;
        while segs.get(rest_idx).map(String::as_str) == Some("super") {
            drop(base.pop());
            rest_idx += 1;
        }
        base.extend(segs.get(rest_idx..).unwrap_or(&[]).iter().cloned());
        base
    } else if first == "self" {
        let mut base: Vec<String> = finfo.mod_path.split("::").map(str::to_owned).collect();
        base.extend(segs.get(1..).unwrap_or(&[]).iter().cloned());
        base
    } else if direct_mods.contains(first) {
        let mut base: Vec<String> = if finfo.mod_path == "lib" || finfo.mod_path == "main" {
            Vec::new()
        } else {
            finfo.mod_path.split("::").map(str::to_owned).collect()
        };
        base.extend(segs.iter().cloned());
        base
    } else {
        return None;
    };

    for len in (1..=candidate_parts.len()).rev() {
        let candidate = candidate_parts.get(..len)?.join("::");
        if pkg.known_mods.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn is_ancestor_mod(target_mod: &str, current_mod: &str) -> bool {
    current_mod
        .strip_prefix(target_mod)
        .is_some_and(|rest| rest.starts_with("::"))
}

pub(super) fn resolve_zone<'a>(
    policy: &'a BoundariesPolicy,
    pkg_name: &str,
    component: &str,
) -> Option<&'a ZoneConfig> {
    policy
        .zones
        .iter()
        .find(|z| z.modules.iter().any(|m| m == component))
        .or_else(|| {
            policy
                .zones
                .iter()
                .find(|z| z.modules.iter().any(|m| m == pkg_name))
        })
}
