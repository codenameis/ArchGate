use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::cohesion::CohesionFinding;
use crate::policy::{self, PolicyError, PolicyMode};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

use super::hygiene::HygieneFinding;
use super::shotgun::ShotgunFinding;

const BASELINE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDoc {
    pub version: u32,
    pub fingerprints: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RatchetSummary {
    pub baseline_count: usize,
    pub resolved_count: usize,
    pub remaining_baseline_count: usize,
    pub new_count: usize,
}

#[must_use]
fn baseline_path(paths: &WorkspacePaths) -> PathBuf {
    paths.root.join(".archgate").join("baseline.json")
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
    format!("{}:{}:{}", finding.kind, finding.file, finding.symbol)
}

fn collect_all_fingerprints(
    cohesion: &[CohesionFinding],
    shotgun: &[ShotgunFinding],
    hygiene: &[HygieneFinding],
) -> BTreeSet<String> {
    let mut fps = BTreeSet::new();
    for f in cohesion {
        fps.insert(cohesion_fingerprint(f));
    }
    for f in shotgun {
        fps.insert(shotgun_fingerprint(f));
    }
    for f in hygiene {
        fps.insert(hygiene_fingerprint(f));
    }
    fps
}

pub(super) fn write_baseline(
    paths: &WorkspacePaths,
    cohesion: &[CohesionFinding],
    shotgun: &[ShotgunFinding],
    hygiene: &[HygieneFinding],
) -> Result<usize, WorkspaceError> {
    let doc = BaselineDoc {
        version: BASELINE_VERSION,
        fingerprints: collect_all_fingerprints(cohesion, shotgun, hygiene),
    };
    let count = doc.fingerprints.len();
    workspace::write_json_atomic(&baseline_path(paths), &doc)?;
    Ok(count)
}

pub(super) fn apply_baseline_diff(
    paths: &WorkspacePaths,
    cohesion: &mut Vec<CohesionFinding>,
    shotgun: &mut Vec<ShotgunFinding>,
    hygiene: &mut Vec<HygieneFinding>,
) -> Result<RatchetSummary, WorkspaceError> {
    let path = baseline_path(paths);
    let baseline: BTreeSet<String> = match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str::<BaselineDoc>(&raw)?.fingerprints,
        Err(err) if err.kind() == ErrorKind::NotFound => BTreeSet::new(),
        Err(source) => return Err(WorkspaceError::Io { path, source }),
    };

    let current_all = collect_all_fingerprints(cohesion, shotgun, hygiene);
    let resolved_count = baseline
        .iter()
        .filter(|fp| !current_all.contains(*fp))
        .count();
    let remaining_baseline_count = baseline.len().saturating_sub(resolved_count);

    cohesion.retain(|f| !baseline.contains(&cohesion_fingerprint(f)));
    shotgun.retain(|f| !baseline.contains(&shotgun_fingerprint(f)));
    hygiene.retain(|f| !baseline.contains(&hygiene_fingerprint(f)));

    let new_count = cohesion.len() + shotgun.len() + hygiene.len();
    Ok(RatchetSummary {
        baseline_count: baseline.len(),
        resolved_count,
        remaining_baseline_count,
        new_count,
    })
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
