use std::collections::BTreeSet;

use serde::Serialize;

use crate::boundary;
use crate::git_history::{self, GitHistoryOptions};
use crate::graph::{self, WorkspaceGraph};
use crate::policy::{self, BoundariesPolicy, NetworkMode, PolicyMode, ZoneConfig};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::WorkspacePaths;

use super::AuditError;
use super::infer::{InferGranularity, UnitGraph, extract_src_top_component, extract_unit_graph};

const MAX_ONE_WAY_CANDIDATES: usize = 25;
const MAX_CROSS_ZONE_COCHANGES: usize = 15;
const MIN_COCHANGE_COUNT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VetOptions {
    pub window_days: u32,
    pub git_mode: GitMode,
    pub network: NetworkMode,
    pub today_ymd: Option<(u32, u8, u8)>,
}

impl Default for VetOptions {
    fn default() -> Self {
        Self {
            window_days: 90,
            git_mode: GitMode::Auto,
            network: NetworkMode::Offline,
            today_ymd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VetFinding {
    pub rule_id: String,
    pub severity: String,
    pub target: String,
    pub detail: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VetReport {
    pub status: String,
    pub policy_mode: PolicyMode,
    pub zones: usize,
    pub mapped_units: usize,
    pub unowned: Vec<VetFinding>,
    pub stale_refs: Vec<VetFinding>,
    pub stale_allows: Vec<VetFinding>,
    pub one_way_candidates: Vec<VetFinding>,
    pub cross_zone_cochanges: Vec<VetFinding>,
    pub waiver_findings: Vec<VetFinding>,
}

pub fn run_vet(paths: &WorkspacePaths, opts: &VetOptions) -> Result<VetReport, AuditError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)?;
    let pkg_summaries = crate::workspace::summarize_packages(&ctx.metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;

    let preferred = if policy.zones.iter().any(|z| !z.crates.is_empty()) {
        InferGranularity::Crate
    } else {
        InferGranularity::Auto
    };
    let unit_graph = extract_unit_graph(&paths.root, &ctx, &graph, preferred);

    let (unowned, mapped_units) = collect_unowned(&policy, &unit_graph);
    let stale_refs = collect_stale_refs(&policy, &unit_graph);
    let stale_allows = collect_stale_allows(&policy, &unit_graph);
    let one_way_candidates = collect_one_way_candidates(&policy, &unit_graph);
    let cross_zone_cochanges =
        collect_cross_zone_cochanges(paths, &ctx, &policy, &unit_graph, opts)?;
    let waiver_findings = collect_waiver_findings(paths, &ctx, &policy, &graph, opts.today_ymd)?;

    let has_drift = !(unowned.is_empty()
        && stale_refs.is_empty()
        && stale_allows.is_empty()
        && one_way_candidates.is_empty()
        && cross_zone_cochanges.is_empty()
        && waiver_findings.is_empty());

    Ok(VetReport {
        status: if has_drift { "drift" } else { "clean" }.to_owned(),
        policy_mode: policy.policy_mode,
        zones: policy.zones.len(),
        mapped_units,
        unowned,
        stale_refs,
        stale_allows,
        one_way_candidates,
        cross_zone_cochanges,
        waiver_findings,
    })
}

fn collect_unowned(policy: &BoundariesPolicy, unit_graph: &UnitGraph) -> (Vec<VetFinding>, usize) {
    let mut unowned = Vec::new();
    let mut mapped = 0usize;
    for unit in &unit_graph.unit_names {
        let resolved = match unit_graph.granularity {
            InferGranularity::Crate => policy.resolve_zone(unit, "lib"),
            InferGranularity::Module | InferGranularity::Auto => {
                policy.resolve_zone(&unit_graph.root_pkg_name, unit)
            }
        };
        if resolved.is_some() {
            mapped += 1;
        } else if policy.policy_mode == PolicyMode::Explicit {
            unowned.push(VetFinding {
                rule_id: "VET-UNOWNED".to_owned(),
                severity: "warning".to_owned(),
                target: unit.clone(),
                detail: format!(
                    "{} `{unit}` is not assigned to any zone in boundaries.toml",
                    unit_graph.granularity.as_str()
                ),
                suggestion: format!("assign `{unit}` to an explicit [[zones]] entry"),
            });
        }
    }
    (unowned, mapped)
}

fn collect_stale_refs(policy: &BoundariesPolicy, unit_graph: &UnitGraph) -> Vec<VetFinding> {
    if policy.policy_mode != PolicyMode::Explicit {
        return Vec::new();
    }
    let mut out = Vec::new();
    for zone in &policy.zones {
        for c in &zone.crates {
            let norm = c.replace('-', "_");
            let found = unit_graph
                .crate_names
                .iter()
                .any(|pkg| pkg == c || pkg.replace('-', "_") == norm);
            if !found {
                out.push(VetFinding {
                    rule_id: "VET-STALE-REF".to_owned(),
                    severity: "warning".to_owned(),
                    target: format!("zone.{}.crates:{c}", zone.name),
                    detail: format!("zone `{}` references missing crate `{c}`", zone.name),
                    suggestion: format!("remove or rename `{c}` in zone `{}`", zone.name),
                });
            }
        }
        for m in &zone.modules {
            let norm = m.replace('-', "_");
            let found = unit_graph.module_names.contains(m)
                || unit_graph
                    .crate_names
                    .iter()
                    .any(|pkg| pkg == m || pkg.replace('-', "_") == norm);
            if !found {
                out.push(VetFinding {
                    rule_id: "VET-STALE-REF".to_owned(),
                    severity: "warning".to_owned(),
                    target: format!("zone.{}.modules:{m}", zone.name),
                    detail: format!(
                        "zone `{}` references missing module or crate `{m}`",
                        zone.name
                    ),
                    suggestion: format!("remove or rename `{m}` in zone `{}`", zone.name),
                });
            }
        }
    }
    out
}

fn collect_stale_allows(policy: &BoundariesPolicy, unit_graph: &UnitGraph) -> Vec<VetFinding> {
    if policy.policy_mode != PolicyMode::Explicit {
        return Vec::new();
    }
    let mut observed: BTreeSet<(String, String)> = BTreeSet::new();
    for (src, dsts) in &unit_graph.edges {
        let Some(sz) = resolve_unit_zone(policy, unit_graph, src) else {
            continue;
        };
        for dst in dsts {
            if let Some(dz) = resolve_unit_zone(policy, unit_graph, dst)
                && sz.name != dz.name
            {
                observed.insert((sz.name.clone(), dz.name.clone()));
            }
        }
    }

    let zone_names: BTreeSet<&str> = policy.zones.iter().map(|z| z.name.as_str()).collect();
    let mut out = Vec::new();
    for zone in &policy.zones {
        for allowed in &zone.allow_depends_on {
            if !zone_names.contains(allowed.as_str()) {
                out.push(VetFinding {
                    rule_id: "VET-STALE-ALLOW".to_owned(),
                    severity: "warning".to_owned(),
                    target: format!("{} -> {allowed}", zone.name),
                    detail: format!("zone `{}` allows non-existent zone `{allowed}`", zone.name),
                    suggestion: format!("remove unknown zone `{allowed}` from allow_depends_on"),
                });
            } else if !observed.contains(&(zone.name.clone(), allowed.clone())) {
                out.push(VetFinding {
                    rule_id: "VET-STALE-ALLOW".to_owned(),
                    severity: "info".to_owned(),
                    target: format!("{} -> {allowed}", zone.name),
                    detail: format!(
                        "zone `{}` allows `{allowed}`, but 0 actual dependencies cross this edge",
                        zone.name
                    ),
                    suggestion: format!(
                        "tighten `allow_depends_on` on `{}` by removing unused `{allowed}`",
                        zone.name
                    ),
                });
            }
        }
    }
    out
}

fn collect_one_way_candidates(
    policy: &BoundariesPolicy,
    unit_graph: &UnitGraph,
) -> Vec<VetFinding> {
    let mut out = Vec::new();
    for (src, dsts) in &unit_graph.edges {
        for dst in dsts {
            if src == dst {
                continue;
            }
            let reverse_exists = unit_graph
                .edges
                .get(dst)
                .is_some_and(|back| back.contains(src));
            if reverse_exists {
                continue;
            }
            let same_open_zone = match (
                resolve_unit_zone(policy, unit_graph, src),
                resolve_unit_zone(policy, unit_graph, dst),
            ) {
                (Some(sz), Some(dz)) => sz.name == dz.name && sz.allow_intra_zone,
                _ => policy.policy_mode == PolicyMode::ZeroConfig,
            };
            if same_open_zone || policy.policy_mode == PolicyMode::ZeroConfig {
                out.push(VetFinding {
                    rule_id: "VET-ONE-WAY".to_owned(),
                    severity: "info".to_owned(),
                    target: format!("{src} -> {dst}"),
                    detail: format!(
                        "strictly one-way dependency `{src} -> {dst}` (0 reverse edges)"
                    ),
                    suggestion: format!(
                        "consider isolating `{dst}` below `{src}` in a lower zone or setting allow_intra_zone = false"
                    ),
                });
            }
            if out.len() >= MAX_ONE_WAY_CANDIDATES {
                return out;
            }
        }
    }
    out
}

fn collect_cross_zone_cochanges(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    policy: &BoundariesPolicy,
    unit_graph: &UnitGraph,
    opts: &VetOptions,
) -> Result<Vec<VetFinding>, AuditError> {
    if policy.policy_mode != PolicyMode::Explicit {
        return Ok(Vec::new());
    }
    let hist = git_history::collect_git_history_with_vcs(
        paths,
        &ctx.vcs,
        &GitHistoryOptions {
            window_days: opts.window_days,
            git_mode: opts.git_mode,
            ..GitHistoryOptions::default()
        },
    )?;

    let pkg_dirs = super::infer::collect_pkg_rel_dirs(&paths.root, &ctx.metadata);
    let mut pairs = hist.co_changes;
    pairs.sort_by_key(|a| std::cmp::Reverse(a.co_change_count));

    let mut out = Vec::new();
    for pair in pairs {
        if pair.co_change_count < MIN_COCHANGE_COUNT {
            continue;
        }
        let za = resolve_file_zone(policy, unit_graph, &pkg_dirs, &pair.file_a);
        let zb = resolve_file_zone(policy, unit_graph, &pkg_dirs, &pair.file_b);
        if let (Some(a), Some(b)) = (za, zb)
            && a.name != b.name
        {
            out.push(VetFinding {
                rule_id: "VET-COCHANGE-CROSS-ZONE".to_owned(),
                severity: "info".to_owned(),
                target: format!("{} <-> {}", pair.file_a, pair.file_b),
                detail: format!(
                    "files in distinct zones (`{}` vs `{}`) co-changed {} times in {}d",
                    a.name, b.name, pair.co_change_count, opts.window_days
                ),
                suggestion: "inspect whether these files share an implicit boundary or belong in the same slice".to_owned(),
            });
            if out.len() >= MAX_CROSS_ZONE_COCHANGES {
                break;
            }
        }
    }
    Ok(out)
}

fn collect_waiver_findings(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    policy: &BoundariesPolicy,
    graph: &WorkspaceGraph,
    today_override: Option<(u32, u8, u8)>,
) -> Result<Vec<VetFinding>, AuditError> {
    if policy.waivers.is_empty() {
        return Ok(Vec::new());
    }
    let today = today_override.or_else(policy::today_ymd_utc);
    let raw_diags = boundary::collect_unwaived_full_diagnostics(paths, ctx, policy, graph)
        .map_err(|err| {
            AuditError::Json(serde_json::Error::io(std::io::Error::other(
                err.to_string(),
            )))
        })?;

    let mut audit_targets: Option<Vec<(String, Option<String>, String)>> = None;
    let mut out = Vec::new();
    for waiver in &policy.waivers {
        if policy::is_waiver_expired(waiver, today) {
            out.push(VetFinding {
                rule_id: "VET-WAIVER-EXPIRED".to_owned(),
                severity: "error".to_owned(),
                target: format!("waiver.{}", waiver.id),
                detail: format!(
                    "waiver `{}` expired on {} (reason: {})",
                    waiver.id,
                    waiver.expires.as_deref().unwrap_or("unknown"),
                    waiver.reason
                ),
                suggestion: format!(
                    "resolve `{}` violations or renew/remove waiver `{}`",
                    waiver.rule, waiver.id
                ),
            });
            continue;
        }
        let matched_boundary = raw_diags
            .iter()
            .any(|d| policy::waiver_matches_diagnostic(waiver, d));
        if matched_boundary {
            continue;
        }
        let targets = if let Some(cached) = &audit_targets {
            cached
        } else {
            let loaded = super::report::collect_unwaived_audit_targets(paths, ctx, policy, graph)?;
            audit_targets.insert(loaded)
        };
        let matched_audit = targets.iter().any(|(rule, sub, file)| {
            policy::waiver_matches_target(waiver, rule, sub.as_deref(), file)
        });
        if !matched_audit {
            out.push(VetFinding {
                rule_id: "VET-WAIVER-UNUSED".to_owned(),
                severity: "warning".to_owned(),
                target: format!("waiver.{}", waiver.id),
                detail: format!(
                    "waiver `{}` ({} on `{}`) matched 0 diagnostics",
                    waiver.id, waiver.rule, waiver.scope
                ),
                suggestion: format!("remove stale [[waivers]] entry `{}`", waiver.id),
            });
        }
    }
    Ok(out)
}

fn resolve_unit_zone<'a>(
    policy: &'a BoundariesPolicy,
    unit_graph: &UnitGraph,
    unit: &str,
) -> Option<&'a ZoneConfig> {
    match unit_graph.granularity {
        InferGranularity::Crate => policy.resolve_zone(unit, "lib"),
        InferGranularity::Module | InferGranularity::Auto => {
            policy.resolve_zone(&unit_graph.root_pkg_name, unit)
        }
    }
}

fn resolve_file_zone<'a>(
    policy: &'a BoundariesPolicy,
    unit_graph: &UnitGraph,
    pkg_dirs: &[(String, String)],
    rel_file: &str,
) -> Option<&'a ZoneConfig> {
    let pkg = super::infer::match_pkg_for_file(pkg_dirs, rel_file)
        .unwrap_or_else(|| unit_graph.root_pkg_name.clone());
    let comp = extract_src_top_component(rel_file).unwrap_or_else(|| "lib".to_owned());
    policy.resolve_zone(&pkg, &comp)
}

#[cfg(test)]
mod tests {
    #[test]
    fn vet_reports_unowned_stale_ref_stale_allow_one_way_and_waivers() {
        use super::{VetOptions, run_vet};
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
            "[package]\nname = \"vet_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write(
            "src/lib.rs",
            "pub mod core;\npub mod api;\npub mod orphan;\n",
        );
        write("src/core.rs", "pub fn base() -> i32 { 1 }\n");
        write(
            "src/api.rs",
            "pub fn call() -> i32 { crate::core::base() }\n",
        );
        write("src/orphan.rs", "pub fn lonely() {}\n");
        write(
            "boundaries.toml",
            r#"
[[zones]]
name = "core"
profile = "application"
modules = ["core", "ghost_mod"]
allow_depends_on = []

[[zones]]
name = "app"
profile = "application"
modules = ["api"]
allow_depends_on = ["core"]

[[waivers]]
id = "old_waiver"
rule = "ARCH-001"
scope = "src/core.rs"
reason = "Expired"
expires = "2020-01-01"

[[waivers]]
id = "unused_waiver"
rule = "ARCH-001"
scope = "src/api.rs"
reason = "No longer needed"
"#,
        );

        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let rep = run_vet(
            &paths,
            &VetOptions {
                git_mode: GitMode::Off,
                today_ymd: Some((2026, 12, 17)),
                ..VetOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep.status, "drift");
        assert!(rep.unowned.iter().any(|f| f.target == "orphan"));
        assert!(
            rep.stale_refs
                .iter()
                .any(|f| f.target.contains("ghost_mod"))
        );
        assert_eq!(rep.stale_allows.len(), 0);
        assert!(
            rep.waiver_findings
                .iter()
                .any(|f| f.rule_id == "VET-WAIVER-EXPIRED")
        );
        assert!(
            rep.waiver_findings
                .iter()
                .any(|f| f.rule_id == "VET-WAIVER-UNUSED")
        );
    }
}
