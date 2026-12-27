use std::fmt::{self, Write as _};

use crate::policy::RattleDiagnostic;

use super::{ReportFormat, StandaloneReport};

pub(super) fn render_report(
    report: &StandaloneReport,
    format: ReportFormat,
) -> Result<String, String> {
    match format {
        ReportFormat::Json => {
            let mut out =
                serde_json::to_string_pretty(report).map_err(|err| format!("error: {err}"))?;
            out.push('\n');
            Ok(out)
        }
        ReportFormat::Markdown => render_markdown(report).map_err(|err| format!("error: {err}")),
        ReportFormat::Text => render_text(report).map_err(|err| format!("error: {err}")),
    }
}

fn render_markdown(report: &StandaloneReport) -> Result<String, fmt::Error> {
    let mut out = String::new();
    let s = &report.summary;
    writeln!(out, "# ArchGate Standalone Review Report")?;
    writeln!(out)?;
    writeln!(out, "| Item | Value |")?;
    writeln!(out, "|---|---|")?;
    writeln!(out, "| Target | `{}` |", report.root)?;
    writeln!(
        out,
        "| Mode | `{}` (read-only: `{}`) |",
        report.mode, report.read_only
    )?;
    writeln!(out, "| Config | `{}` |", report.config_source)?;
    writeln!(
        out,
        "| Packages / Files | {} / {} |",
        s.packages_count, s.files_scanned
    )?;
    writeln!(out, "| Clippy | {} |", report.clippy_status)?;
    writeln!(out, "| SCIP | {} |", report.scip_status)?;
    writeln!(out, "| Local LLM | {} |", report.slm_status)?;
    writeln!(
        out,
        "| Total Issues | **{}** (boundary={}, arch_warns={}, rattle={}, cohesion={}, shotgun={}, hygiene={}, signals={}, slm_escalated={}/{}) |",
        s.total_issues,
        s.blocking_or_arch,
        s.arch_warnings,
        s.rattle_diagnostics,
        s.cohesion_findings,
        s.shotgun_findings,
        s.hygiene_findings,
        s.signal_findings,
        s.slm_escalated,
        s.slm_total_checked
    )?;
    if !report.mermaid_specs_checked.is_empty() {
        writeln!(
            out,
            "| Mermaid Specs | {} |",
            report.mermaid_specs_checked.join(", ")
        )?;
    }
    writeln!(out)?;

    append_md_notes(&mut out, &report.notes)?;
    append_md_blocking_section(&mut out, report)?;
    append_md_arch_warnings_section(&mut out, report)?;
    append_md_cohesion_and_signals(&mut out, report)?;
    append_md_slm_section(&mut out, report)?;
    append_md_top_files_and_checklist(&mut out, report)?;
    Ok(out)
}

fn append_md_notes(out: &mut String, notes: &[String]) -> fmt::Result {
    if notes.is_empty() {
        return Ok(());
    }
    writeln!(out, "## Execution Notes")?;
    for note in notes {
        writeln!(out, "- {note}")?;
    }
    writeln!(out)
}

fn append_md_blocking_section(out: &mut String, report: &StandaloneReport) -> fmt::Result {
    writeln!(out, "## 1. Architecture, Trust & Rattle Violations")?;
    let critical: Vec<&RattleDiagnostic> = report
        .rattle_diagnostics
        .iter()
        .filter(|d| is_critical_rule(&d.rule_id))
        .collect();
    if report.boundary_violations.is_empty() && critical.is_empty() {
        writeln!(out, "- None detected.")?;
        return writeln!(out);
    }
    for d in &report.boundary_violations {
        writeln!(
            out,
            "- `[{}]` `{}:{}` — {}",
            d.rule_id, d.file, d.line, d.message
        )?;
    }
    for d in critical {
        writeln!(
            out,
            "- `[{}]` `{}:{}:{}` — {} | fix: {}",
            d.rule_id, d.file, d.line, d.col, d.message, d.fix
        )?;
    }
    writeln!(out)
}

fn append_md_arch_warnings_section(out: &mut String, report: &StandaloneReport) -> fmt::Result {
    if report.architecture_warnings.is_empty() && report.approved_governance.is_empty() {
        return Ok(());
    }
    writeln!(out, "## Architecture Warnings & Approved Governance")?;
    for w in &report.architecture_warnings {
        writeln!(
            out,
            "- `[{}]` `{}:{}` ({}) — {}",
            w.rule_id, w.file, w.line, w.category, w.message
        )?;
    }
    for note in &report.approved_governance {
        writeln!(
            out,
            "- `[GOVERNANCE:{}]` `{}` ({}) — {}",
            note.kind, note.id, note.scope, note.summary
        )?;
    }
    writeln!(out)
}

fn append_md_cohesion_and_signals(out: &mut String, report: &StandaloneReport) -> fmt::Result {
    writeln!(out, "## 2. Cohesion, Anti-Patterns, Hygiene & Signals")?;
    let structural: Vec<&RattleDiagnostic> = report
        .rattle_diagnostics
        .iter()
        .filter(|d| !is_critical_rule(&d.rule_id))
        .collect();
    let signals = report.audit.signals.as_deref().unwrap_or(&[]);
    if structural.is_empty()
        && report.enum_branching_hotspots.is_empty()
        && report.audit.cohesion.is_empty()
        && report.audit.shotgun.is_empty()
        && report.audit.hygiene.is_empty()
        && signals.is_empty()
    {
        writeln!(out, "- None detected.")?;
        return writeln!(out);
    }
    if !report.enum_branching_hotspots.is_empty() {
        writeln!(out, "### Top External Enum Branching Hotspots (RG-COH-004)")?;
        writeln!(
            out,
            "| Enum | Defined In | Distinct Files | Branch Sites | Sample Files |"
        )?;
        writeln!(out, "|---|---|---|---|---|")?;
        for hs in &report.enum_branching_hotspots {
            writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} |",
                hs.enum_name,
                hs.defined_in,
                hs.distinct_files,
                hs.branch_sites,
                hs.sample_files.join(", ")
            )?;
        }
        writeln!(out)?;
    }
    for d in structural {
        writeln!(
            out,
            "- `[{}]` `{}:{}:{}` — {} | fix: {}",
            d.rule_id, d.file, d.line, d.col, d.message, d.fix
        )?;
    }
    for c in &report.audit.cohesion {
        writeln!(out, "- `[{}]` `{}`", c.rule_id(), c.primary_file())?;
    }
    for sh in &report.audit.shotgun {
        writeln!(
            out,
            "- `[{}]` `{}` (co_change={}, score={:.1})",
            sh.rule_id,
            sh.files.join(", "),
            sh.co_change_count,
            sh.score
        )?;
    }
    for h in &report.audit.hygiene {
        writeln!(
            out,
            "- `[{}]` `{}:{}` (`{}`) — {}",
            h.kind, h.file, h.line, h.symbol, h.message
        )?;
    }
    for sig in signals {
        writeln!(
            out,
            "- `[{}]` `{}:{}` — {}",
            sig.rule_id, sig.file, sig.line, sig.message
        )?;
    }
    writeln!(out)
}

fn append_md_slm_section(out: &mut String, report: &StandaloneReport) -> fmt::Result {
    writeln!(out, "## 3. Optional Local LLM (`xhigh`) Semantic Review")?;
    if report.slm_findings.is_empty() {
        writeln!(out, "- Status: {}", report.slm_status)?;
        return writeln!(out);
    }
    writeln!(
        out,
        "| Task | Location | Verdict | Confidence | Escalated | Cited | Rationale |"
    )?;
    writeln!(out, "|---|---|---|---|---|---|---|")?;
    for f in &report.slm_findings {
        let cited = f
            .cited_lines
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rationale = f.rationale.replace('|', "\\|").replace('\n', " ");
        writeln!(
            out,
            "| `{}` | `{}:{}` | `{}` | {:.2} | `{}` | {} | {} |",
            f.task_kind,
            f.file,
            f.target_line,
            f.verdict,
            f.confidence,
            f.escalated,
            cited,
            rationale
        )?;
    }
    writeln!(out)
}

fn append_md_top_files_and_checklist(out: &mut String, report: &StandaloneReport) -> fmt::Result {
    writeln!(out, "## 4. Top Problematic Files")?;
    if report.top_files.is_empty() {
        writeln!(out, "- No problematic files found.")?;
    } else {
        writeln!(out, "| File | Issue Count | Categories |")?;
        writeln!(out, "|---|---|---|")?;
        for tf in &report.top_files {
            writeln!(
                out,
                "| `{}` | {} | {} |",
                tf.file,
                tf.count,
                tf.categories.join(", ")
            )?;
        }
    }
    writeln!(out)?;
    writeln!(out, "## 5. Fix Checklist")?;
    if report.boundary_violations.is_empty()
        && report.rattle_diagnostics.is_empty()
        && !report.slm_findings.iter().any(|f| f.escalated)
    {
        return writeln!(out, "- No blocking action items.");
    }
    for d in &report.boundary_violations {
        writeln!(
            out,
            "- [ ] `[{}]` `{}:{}` — {}",
            d.rule_id, d.file, d.line, d.message
        )?;
    }
    for d in &report.rattle_diagnostics {
        writeln!(
            out,
            "- [ ] `[{}]` `{}:{}` — {}",
            d.rule_id, d.file, d.line, d.fix
        )?;
    }
    for f in report.slm_findings.iter().filter(|x| x.escalated) {
        writeln!(
            out,
            "- [ ] `[SLM:{}]` `{}:{}` — {}",
            f.task_kind, f.file, f.target_line, f.rationale
        )?;
    }
    Ok(())
}

fn render_text(report: &StandaloneReport) -> Result<String, fmt::Error> {
    let mut out = String::new();
    let s = &report.summary;
    writeln!(
        out,
        "REPORT root={} total={} boundary={} arch_warns={} rattle={} cohesion={} shotgun={} hygiene={} signals={} slm={} ({}/{})",
        report.root,
        s.total_issues,
        s.blocking_or_arch,
        s.arch_warnings,
        s.rattle_diagnostics,
        s.cohesion_findings,
        s.shotgun_findings,
        s.hygiene_findings,
        s.signal_findings,
        report.slm_status,
        s.slm_escalated,
        s.slm_total_checked
    )?;
    for note in &report.notes {
        writeln!(out, "NOTE {note}")?;
    }
    for d in &report.boundary_violations {
        writeln!(out, "[{}] {}:{}: {}", d.rule_id, d.file, d.line, d.message)?;
    }
    for w in &report.architecture_warnings {
        writeln!(
            out,
            "[ARCH-WARN:{}] {}:{}: {}",
            w.rule_id, w.file, w.line, w.message
        )?;
    }
    for hs in &report.enum_branching_hotspots {
        writeln!(
            out,
            "ENUM-HOTSPOT {} ({}): files={} sites={}",
            hs.enum_name, hs.defined_in, hs.distinct_files, hs.branch_sites
        )?;
    }
    for d in &report.rattle_diagnostics {
        writeln!(out, "{}", d.format_inline())?;
    }
    for h in &report.audit.hygiene {
        writeln!(out, "[{}] {}:{}: {}", h.kind, h.file, h.line, h.message)?;
    }
    for sig in report.audit.signals.as_deref().unwrap_or(&[]) {
        writeln!(
            out,
            "[{}] {}:{}: {}",
            sig.rule_id, sig.file, sig.line, sig.message
        )?;
    }
    for f in &report.slm_findings {
        writeln!(
            out,
            "[SLM:{}] {}:{}: {} (conf={:.2}, escalated={}) — {}",
            f.task_kind, f.file, f.target_line, f.verdict, f.confidence, f.escalated, f.rationale
        )?;
    }
    Ok(out)
}

fn is_critical_rule(rule_id: &str) -> bool {
    rule_id.starts_with("RG-TCB-")
        || rule_id.starts_with("RG-DAG-")
        || rule_id.starts_with("RG-HACK-")
        || rule_id.starts_with("RG-TEST-")
        || rule_id.starts_with("RG-MMD-")
        || rule_id.starts_with("RG-CLIPPY-")
        || rule_id.starts_with("clippy::")
}
