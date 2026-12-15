use crate::cohesion::CohesionFinding;
use crate::git_history::{self, GitHistoryOptions};
use crate::policy::PolicyMode;
use crate::vcs::VcsBackend;
use crate::workspace::WorkspacePaths;

use super::baseline;
use super::hygiene::HygieneFinding;
use super::hygiene_rules;
use super::shotgun::{self, ShotgunFinding};
use super::signals::SignalFinding;
use super::{AuditBaselineMode, AuditError, AuditFormat, AuditOptions, AuditReport, AuditResult};

pub(super) struct CollectedAuditFindings {
    pub(super) cohesion: Vec<CohesionFinding>,
    pub(super) shotgun: Vec<ShotgunFinding>,
    pub(super) hygiene: Vec<HygieneFinding>,
    pub(super) signals: Vec<SignalFinding>,
    pub(super) skipped: Vec<String>,
    pub(super) policy_mode: PolicyMode,
    pub(super) git_status: git_history::GitHistoryStatus,
}

pub(super) struct FinalizeCtx<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) opts: &'a AuditOptions,
    pub(super) vcs: &'a VcsBackend,
    pub(super) hist_opts: &'a GitHistoryOptions,
    pub(super) scip_label: &'a str,
}

pub(super) fn finalize_audit_report(
    ctx: &FinalizeCtx<'_>,
    mut collected: CollectedAuditFindings,
) -> Result<AuditResult, AuditError> {
    let ratchet = match ctx.opts.baseline_mode {
        AuditBaselineMode::Write => {
            baseline::write_baseline(
                ctx.paths,
                &collected.cohesion,
                &collected.shotgun,
                &collected.hygiene,
                &collected.signals,
            )?;
            None
        }
        AuditBaselineMode::Diff => Some(baseline::apply_baseline_diff(
            ctx.paths,
            &mut collected.cohesion,
            &mut collected.shotgun,
            &mut collected.hygiene,
            &mut collected.signals,
        )?),
        AuditBaselineMode::None => None,
    };
    let has_blocking_issues = !(collected.cohesion.is_empty()
        && collected.shotgun.is_empty()
        && collected
            .hygiene
            .iter()
            .all(|h| hygiene_rules::is_non_blocking_hygiene_kind(&h.kind)));
    let has_any_findings =
        has_blocking_issues || !collected.hygiene.is_empty() || !collected.signals.is_empty();
    collected.shotgun.truncate(ctx.opts.top);
    collected.hygiene.truncate(ctx.opts.max_hygiene);
    shotgun::attach_hot_fns(ctx.paths, ctx.vcs, &mut collected.shotgun, ctx.hist_opts)?;
    let report = AuditReport {
        status: if has_any_findings { "issues" } else { "ok" }.to_owned(),
        touched: None,
        policy_mode: Some(collected.policy_mode),
        git_mode: Some(git_mode_label(collected.git_status).to_owned()),
        scip: ctx.scip_label.to_owned(),
        skipped: collected.skipped,
        cohesion: collected.cohesion,
        shotgun: collected.shotgun,
        hygiene: collected.hygiene,
        signals: Some(collected.signals),
        ratchet,
    };
    let output = format_audit_output(&report, ctx.opts.format)?;
    Ok(AuditResult {
        exit_code: u8::from(has_blocking_issues),
        output,
        report,
    })
}

pub(super) fn build_zero_touched_result(format: AuditFormat) -> Result<AuditResult, AuditError> {
    let report = AuditReport {
        status: "ok".to_owned(),
        touched: Some(0),
        policy_mode: None,
        git_mode: None,
        scip: "skipped_no_changes".to_owned(),
        skipped: Vec::new(),
        cohesion: Vec::new(),
        shotgun: Vec::new(),
        hygiene: Vec::new(),
        signals: None,
        ratchet: None,
    };
    let output = format_audit_output(&report, format)?;
    Ok(AuditResult {
        exit_code: 0,
        output,
        report,
    })
}

fn format_audit_output(report: &AuditReport, format: AuditFormat) -> Result<String, AuditError> {
    match format {
        AuditFormat::Agent => {
            let mut line = serde_json::to_string(report)?;
            line.push('\n');
            Ok(line)
        }
        AuditFormat::Human => Ok(format!(
            "status={} scip={} cohesion={} shotgun={} hygiene={} signals={}\n",
            report.status,
            report.scip,
            report.cohesion.len(),
            report.shotgun.len(),
            report.hygiene.len(),
            report.signals.as_ref().map_or(0, Vec::len),
        )),
    }
}

const fn git_mode_label(status: git_history::GitHistoryStatus) -> &'static str {
    match status {
        git_history::GitHistoryStatus::Available => "git",
        git_history::GitHistoryStatus::NoGit => "nogit",
        git_history::GitHistoryStatus::UnbornHead => "unborn",
        git_history::GitHistoryStatus::Disabled => "off",
    }
}
