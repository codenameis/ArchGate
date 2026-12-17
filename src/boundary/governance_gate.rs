use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use cargo_metadata::Metadata;

use crate::graph::WorkspaceGraph;
use crate::policy::{self, BoundariesPolicy, Diagnostic, Severity, ZoneConfig};

use super::layout::{FileNodeInfo, PkgInfo, build_pkg_infos, map_files_to_packages, resolve_zone};

pub(super) struct GovernanceGateInput<'a> {
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) root: &'a Path,
    pub(super) metadata: &'a Metadata,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) dirty_files: &'a BTreeSet<String>,
    pub(super) today: Option<(u32, u8, u8)>,
}

pub(super) fn apply_governance_checks(
    input: &GovernanceGateInput<'_>,
    mut diagnostics: Vec<Diagnostic>,
) -> Vec<Diagnostic> {
    let mut pkgs = build_pkg_infos(input.root, input.metadata);
    let file_map = map_files_to_packages(&mut pkgs, input.graph);

    diagnostics.extend(collect_frozen_with_map(
        input.policy,
        &pkgs,
        &file_map,
        input.dirty_files,
    ));

    for diag in &mut diagnostics {
        if matches!(diag.rule_id.as_str(), "ARCH-001" | "ARCH-UNSAFE-001")
            && !diag.message.contains("[why:")
            && let Some(zone) = resolve_zone_for_rel(input.policy, &pkgs, &file_map, &diag.file)
        {
            let forbidden_crate = extract_forbidden_crate(&diag.message);
            if let Some(why) = policy::format_zone_why(input.policy, zone, forbidden_crate) {
                let Ok(()) = write!(diag.message, " [why: {why}]") else {
                    continue;
                };
            }
        }
    }

    policy::apply_policy_waivers(&input.policy.waivers, diagnostics, input.today)
}

pub(super) fn collect_frozen_diagnostics(
    policy: &BoundariesPolicy,
    root: &Path,
    metadata: &Metadata,
    graph: &WorkspaceGraph,
    dirty_files: &BTreeSet<String>,
) -> Vec<Diagnostic> {
    let mut pkgs = build_pkg_infos(root, metadata);
    let file_map = map_files_to_packages(&mut pkgs, graph);
    collect_frozen_with_map(policy, &pkgs, &file_map, dirty_files)
}

fn collect_frozen_with_map(
    policy: &BoundariesPolicy,
    pkgs: &[PkgInfo],
    file_map: &BTreeMap<String, FileNodeInfo>,
    dirty_files: &BTreeSet<String>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for rel in dirty_files {
        let Some(zone) = resolve_zone_for_rel(policy, pkgs, file_map, rel) else {
            continue;
        };
        if !policy.is_zone_frozen(&zone.name) {
            continue;
        }
        let why_suffix = policy::format_zone_why(policy, zone, None)
            .map_or_default(|why| format!(" [why: {why}]"));
        out.push(Diagnostic {
            rule_id: "ARCH-FROZEN-001".to_owned(),
            severity: Severity::Error,
            file: rel.clone(),
            line: 1,
            message: format!(
                "zone `{}` is frozen and forbids edits to `{rel}`{why_suffix}",
                zone.name
            ),
            baseline_key: None,
        });
    }
    out
}

fn resolve_zone_for_rel<'a>(
    policy: &'a BoundariesPolicy,
    pkgs: &[PkgInfo],
    file_map: &BTreeMap<String, FileNodeInfo>,
    rel: &str,
) -> Option<&'a ZoneConfig> {
    if let Some(finfo) = file_map.get(rel)
        && let Some(pkg) = pkgs.get(finfo.pkg_idx)
    {
        return resolve_zone(policy, &pkg.name, &finfo.top_component);
    }

    let pkg = best_matching_pkg(pkgs, rel)?;
    let rel_in_pkg = if pkg.rel_dir.is_empty() {
        rel
    } else {
        rel.strip_prefix(pkg.rel_dir.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(rel)
    };
    let top_comp = rel_in_pkg
        .strip_prefix("src/")
        .map(|s| s.strip_suffix(".rs").unwrap_or(s))
        .and_then(|s| s.split('/').next())
        .unwrap_or("tests");
    resolve_zone(policy, &pkg.name, top_comp)
}

fn best_matching_pkg<'a>(pkgs: &'a [PkgInfo], rel: &str) -> Option<&'a PkgInfo> {
    let mut best: Option<(usize, &'a PkgInfo)> = None;
    for pkg in pkgs {
        let matches = pkg.rel_dir.is_empty()
            || rel
                .strip_prefix(pkg.rel_dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && best.is_none_or(|(len, _)| pkg.rel_dir.len() >= len) {
            best = Some((pkg.rel_dir.len(), pkg));
        }
    }
    best.map(|(_, pkg)| pkg)
}

fn extract_forbidden_crate(msg: &str) -> Option<&str> {
    for marker in ["forbids crate `", "forbids dependency `"] {
        if let Some(rest) = msg.split_once(marker).map(|(_, r)| r)
            && let Some(name) = rest.split('`').next()
            && !name.is_empty()
        {
            return Some(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn forbidden_crate_extractor_parses_crate_and_dependency_messages() {
        use super::extract_forbidden_crate;

        assert_eq!(
            extract_forbidden_crate("zone `core` forbids crate `tokio`"),
            Some("tokio")
        );
        assert_eq!(
            extract_forbidden_crate("zone `core` forbids dependency `serde_json`"),
            Some("serde_json")
        );
        assert_eq!(
            extract_forbidden_crate("intra-zone dependency `a -> b` forbidden"),
            None
        );
    }
}
