use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::cohesion::CohesionFinding;
use crate::policy::{self, PolicyError, PolicyMode};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

use super::hygiene::HygieneFinding;
use super::shotgun::ShotgunFinding;
use super::signals::SignalFinding;

pub use crate::policy::BaselineDoc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RatchetSummary {
    pub baseline_count: usize,
    pub resolved_count: usize,
    pub remaining_baseline_count: usize,
    pub new_count: usize,
}

fn cohesion_fingerprint(finding: &CohesionFinding) -> String {
    match finding {
        CohesionFinding::WritePartition(f) => format!("COH-001:{}:{}", f.file, f.struct_name),
        CohesionFinding::DisconnectedIslands(f) => {
            let parts = f
                .partitions
                .iter()
                .map(|p| p.join(","))
                .collect::<Vec<_>>()
                .join("|");
            format!("COH-002:{}:{}", f.file, parts)
        }
        CohesionFinding::RestrictedCoupling(f) => format!("COH-003:{}:{}", f.file, f.symbol),
        CohesionFinding::CfgScattering(f) => format!("COH-004:{}:{}", f.file, f.condition),
    }
}

fn shotgun_fingerprint(finding: &ShotgunFinding) -> String {
    format!("{}:{}", finding.rule_id, finding.files.join("+"))
}

fn hygiene_fingerprint(finding: &HygieneFinding) -> String {
    if finding.kind == "file_bloat" {
        format!(
            "file_bloat:{}:{}",
            finding.file,
            finding.tier.as_deref().unwrap_or("advisory")
        )
    } else {
        format!("{}:{}:{}", finding.kind, finding.file, finding.symbol)
    }
}

fn signal_fingerprint(finding: &SignalFinding) -> String {
    format!("{}:{}:{}", finding.rule_id, finding.file, finding.detail)
}

fn collect_all_fingerprints(
    cohesion: &[CohesionFinding],
    shotgun: &[ShotgunFinding],
    hygiene: &[HygieneFinding],
    signals: &[SignalFinding],
) -> BTreeMap<String, usize> {
    let mut fps = BTreeMap::new();
    for f in cohesion {
        *fps.entry(cohesion_fingerprint(f)).or_insert(0) += 1;
    }
    for f in shotgun {
        *fps.entry(shotgun_fingerprint(f)).or_insert(0) += 1;
    }
    for f in hygiene {
        *fps.entry(hygiene_fingerprint(f)).or_insert(0) += 1;
    }
    for f in signals {
        *fps.entry(signal_fingerprint(f)).or_insert(0) += 1;
    }
    fps
}

pub(super) fn write_baseline(
    paths: &WorkspacePaths,
    cohesion: &[CohesionFinding],
    shotgun: &[ShotgunFinding],
    hygiene: &[HygieneFinding],
    signals: &[SignalFinding],
) -> Result<usize, WorkspaceError> {
    let counts = collect_all_fingerprints(cohesion, shotgun, hygiene, signals);
    workspace::merge_and_write_audit_baseline(&paths.baseline, counts)
}

pub(super) fn apply_baseline_diff(
    paths: &WorkspacePaths,
    cohesion: &mut Vec<CohesionFinding>,
    shotgun: &mut Vec<ShotgunFinding>,
    hygiene: &mut Vec<HygieneFinding>,
    signals: &mut Vec<SignalFinding>,
) -> Result<RatchetSummary, WorkspaceError> {
    let baseline = workspace::read_baseline_doc(&paths.baseline)?
        .map_or_default(|doc| doc.effective_audit_counts());

    let current_all = collect_all_fingerprints(cohesion, shotgun, hygiene, signals);
    let baseline_count: usize = baseline.values().sum();
    let remaining_baseline_count: usize = baseline
        .iter()
        .map(|(fp, &base_max)| {
            let cur = current_all.get(fp).copied().unwrap_or(0);
            base_max.min(cur)
        })
        .sum();
    let resolved_count = baseline_count.saturating_sub(remaining_baseline_count);

    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    cohesion.retain(|f| is_over_baseline_cap(&baseline, &cohesion_fingerprint(f), &mut seen));
    shotgun.retain(|f| is_over_baseline_cap(&baseline, &shotgun_fingerprint(f), &mut seen));
    hygiene.retain(|f| is_over_baseline_cap(&baseline, &hygiene_fingerprint(f), &mut seen));
    signals.retain(|f| is_over_baseline_cap(&baseline, &signal_fingerprint(f), &mut seen));

    let new_count = cohesion.len() + shotgun.len() + hygiene.len() + signals.len();
    Ok(RatchetSummary {
        baseline_count,
        resolved_count,
        remaining_baseline_count,
        new_count,
    })
}

fn is_over_baseline_cap(
    baseline: &BTreeMap<String, usize>,
    fp: &str,
    seen: &mut BTreeMap<String, usize>,
) -> bool {
    let max_allowed = baseline.get(fp).copied().unwrap_or(0);
    let count = seen.entry(fp.to_owned()).or_insert(0);
    *count += 1;
    *count > max_allowed
}

pub(super) fn resolve_policy_mode(paths: &WorkspacePaths) -> Result<PolicyMode, PolicyError> {
    let Ok(metadata) = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .current_dir(&paths.root)
        .exec()
    else {
        return Ok(PolicyMode::ZeroConfig);
    };
    let ws_ids: BTreeSet<_> = metadata.workspace_members.iter().collect();
    let pkgs: Vec<policy::PackageTargetSummary> = metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .map(|pkg| policy::PackageTargetSummary {
            name: pkg.name.as_str().to_owned(),
            has_lib_or_proc_macro: pkg.targets.iter().any(|t| {
                t.kind.contains(&cargo_metadata::TargetKind::Lib)
                    || t.kind.contains(&cargo_metadata::TargetKind::ProcMacro)
            }),
        })
        .collect();
    let pol = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkgs,
    )?;
    Ok(pol.policy_mode)
}

pub(super) fn extract_coh003_pairs(cohesion: &[CohesionFinding]) -> BTreeSet<(String, String)> {
    let mut pairs = BTreeSet::new();
    for f in cohesion {
        if let CohesionFinding::RestrictedCoupling(c) = f {
            let pair = if c.file <= c.sole_consumer {
                (c.file.clone(), c.sole_consumer.clone())
            } else {
                (c.sole_consumer.clone(), c.file.clone())
            };
            pairs.insert(pair);
        }
    }
    pairs
}
