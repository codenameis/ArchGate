use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::boundary::mermaid_spec;
use crate::graph::WorkspaceGraph;
use crate::graph::rattle_rules::{
    RattleFileInput, RuleSemanticCtx, check_file_rattle_rules_with_semantic,
    check_workspace_data_clumps, collect_workspace_facts,
};
use crate::policy::{
    FileRole, RattleDiagnostic, RattleExitCode, RattleGateConfig, normalize_rel_path,
};
use crate::scip::ScipSymbolLookup;
use crate::workspace::{self, WorkspacePaths};

use super::super::frontier_packet::FrontierReviewPacket;
use super::mermaid_facts::collect_mermaid_code_facts;
use super::packet_collect::build_scip_result_map;
use super::{RattleRunOutput, RattleScopeMode};

pub(crate) struct Tier2RunInput<'a> {
    pub(crate) paths: &'a WorkspacePaths,
    pub(crate) pkg_map: &'a BTreeMap<String, (String, String)>,
    pub(crate) cfg: &'a RattleGateConfig,
    pub(crate) graph: &'a WorkspaceGraph,
    pub(crate) scope: RattleScopeMode,
    pub(crate) target_files: &'a BTreeSet<String>,
    pub(crate) diff_lines_by_file: &'a BTreeMap<String, BTreeSet<usize>>,
    pub(crate) scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
}

pub(crate) fn run_tier2_static(input: &Tier2RunInput<'_>) -> (Vec<RattleDiagnostic>, usize) {
    let mut loaded: Vec<(String, String, String, bool)> = Vec::new();
    for (rel, analyzed) in &input.graph.files {
        let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel)) else {
            continue;
        };
        let pkg = input
            .pkg_map
            .get(rel)
            .map_or_else(|| "workspace".to_owned(), |(p, _)| p.clone());
        loaded.push((rel.clone(), pkg, src, analyzed.role == FileRole::Test));
    }
    let inputs: Vec<RattleFileInput<'_>> = loaded
        .iter()
        .map(|(rel, pkg, src, is_test)| RattleFileInput {
            rel_path: rel,
            crate_name: pkg,
            source: src,
            is_dedicated_test: *is_test,
            is_workspace_lib_or_mod: rel.ends_with("lib.rs"),
        })
        .collect();
    let facts = collect_workspace_facts(&inputs, input.cfg);
    let mut diags = Vec::new();
    for inp in &inputs {
        if input.scope != RattleScopeMode::Full && !input.target_files.contains(inp.rel_path) {
            continue;
        }
        let scip_map = input
            .scip_lookup
            .map(|lk| build_scip_result_map(lk, inp.rel_path, inp.source));
        let scip_enums = input
            .scip_lookup
            .map(|lk| build_scip_enum_map(lk, inp.rel_path, inp.source));
        diags.extend(check_file_rattle_rules_with_semantic(
            inp,
            input.cfg,
            &facts,
            &RuleSemanticCtx {
                diff_added_lines: input.diff_lines_by_file.get(inp.rel_path),
                scip_result_lines: scip_map.as_ref(),
                scip_enums: scip_enums.as_ref(),
            },
        ));
    }
    let mut clump_and_tramp = check_workspace_data_clumps(input.cfg, &facts);
    if input.scope != RattleScopeMode::Full {
        clump_and_tramp.retain(|d| input.target_files.contains(&d.file));
    }
    diags.extend(clump_and_tramp);
    (diags, inputs.len())
}

fn build_scip_enum_map(
    lookup: &ScipSymbolLookup<'_>,
    rel_path: &str,
    src: &str,
) -> BTreeMap<(usize, usize), (String, String)> {
    let mut map = BTreeMap::new();
    for (idx, line) in src.lines().enumerate() {
        if !line.contains("::") {
            continue;
        }
        let line_1based = idx + 1;
        let mut search_from = 0usize;
        while let Some(pos) = line.get(search_from..).and_then(|s| s.find("::")) {
            let abs = search_from + pos;
            let start_col = line
                .get(..abs)
                .and_then(|head| {
                    head.rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .map(|i| i + 1)
                })
                .unwrap_or(0);
            if let Some(resolved) = lookup.resolve_enum_at(rel_path, line_1based, start_col) {
                map.insert((line_1based, start_col), resolved);
            }
            search_from = abs + 2;
        }
    }
    map
}

pub(crate) fn run_mermaid_diff_checks(
    root: &Path,
    pkg_map: &BTreeMap<String, (String, String)>,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
) -> (Vec<RattleDiagnostic>, Vec<String>) {
    let specs = resolve_spec_list(root, cfg, &[]);
    if specs.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let facts = match collect_mermaid_code_facts(root, pkg_map, graph, scip_lookup) {
        Ok(f) => f,
        Err(msg) => {
            return (
                vec![RattleDiagnostic {
                    rule_id: "RG-MMD-001".to_owned(),
                    exit_code: RattleExitCode::MermaidMismatch.code(),
                    file: specs.first().cloned().unwrap_or_default(),
                    line: 1,
                    col: 1,
                    message: msg,
                    fix: "ensure all Rust source files are valid UTF-8 and parseable".to_owned(),
                }],
                specs,
            );
        }
    };
    let mut out = Vec::new();
    for rel in &specs {
        let raw = match std::fs::read_to_string(root.join(rel)) {
            Ok(text) => text,
            Err(err) => {
                out.push(RattleDiagnostic {
                    rule_id: "RG-MMD-001".to_owned(),
                    exit_code: RattleExitCode::MermaidMismatch.code(),
                    file: rel.clone(),
                    line: 1,
                    col: 1,
                    message: format!("failed to read Mermaid spec: {err}"),
                    fix: "restore a valid UTF-8 .mmd file".to_owned(),
                });
                continue;
            }
        };
        match mermaid_spec::parse_mermaid_spec(rel, &raw) {
            Ok(spec) => out.extend(mermaid_spec::check_mermaid_code_diff_full(&spec, &facts)),
            Err(diag) => out.push(diag),
        }
    }
    (out, specs)
}

pub(super) fn resolve_spec_list(
    root: &Path,
    cfg: &RattleGateConfig,
    explicit: &[PathBuf],
) -> Vec<String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|p| normalize_rel_path(&p.to_string_lossy()))
            .collect();
    }
    let dir = root.join(&cfg.mermaid().spec_dir);
    if !dir.is_dir() {
        return Vec::new();
    }
    WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mmd"))
        })
        .filter_map(|e| {
            e.path()
                .strip_prefix(root)
                .ok()
                .map(|p| normalize_rel_path(&p.to_string_lossy()))
        })
        .collect()
}

pub(super) fn format_failure_output(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    code: RattleExitCode,
    hook_override: Option<u8>,
    diags: &[RattleDiagnostic],
) -> RattleRunOutput {
    let all_lines: Vec<String> = diags.iter().map(RattleDiagnostic::format_inline).collect();
    let cap = cfg.workspace().max_inline_diagnostics.max(1);
    let mut rendered: Vec<String> = all_lines.iter().take(cap).cloned().collect();
    if all_lines.len() > cap {
        if paths.should_write_repo_logs() {
            let log_path = paths.root.join(&cfg.workspace().fail_log);
            let full = all_lines.join("\n") + "\n";
            if let Err(err) = workspace::write_bytes_atomic(&log_path, full.as_bytes()) {
                rendered.push(format!("(failed to write fail log: {err})"));
            } else {
                rendered.push(format!(
                    "... (+{} more in {})",
                    all_lines.len() - cap,
                    cfg.workspace().fail_log
                ));
            }
        } else {
            rendered.push(format!(
                "... (+{} more omitted in stateless mode)",
                all_lines.len() - cap
            ));
        }
    }
    RattleRunOutput {
        exit_code: code.apply_hook_override(hook_override),
        stdout: rendered.join("\n") + "\n",
    }
}

pub(super) fn format_compact_review_summary(packet: &FrontierReviewPacket) -> String {
    let warn_count = packet.architecture_warnings.len();
    let warn_suffix = if warn_count > 0 {
        format!(" arch_warns={warn_count}")
    } else {
        String::new()
    };
    let focus_units: Vec<_> = packet
        .business_logic_review_units
        .iter()
        .filter(|u| !u.focus_reasons.is_empty())
        .collect();
    let focus_suffix = if focus_units.is_empty() {
        String::new()
    } else {
        format!(" formula_focus={}", focus_units.len())
    };
    let mut lines = if packet.escalated_suspicious_slices.is_empty() {
        vec![format!(
            "OK slm={} escalated=0{warn_suffix}{focus_suffix} est_tokens={}",
            packet.slm_status(),
            packet.estimated_tokens()
        )]
    } else {
        let mut head = vec![format!(
            "ESCALATED slm={} count={}{warn_suffix}{focus_suffix} est_tokens={}",
            packet.slm_status(),
            packet.escalated_suspicious_slices.len(),
            packet.estimated_tokens()
        )];
        for esc in &packet.escalated_suspicious_slices {
            head.push(format!(
                "[{}] {}:{}: {} (conf={:.2}) — {}",
                esc.task_kind,
                esc.code_slice.file,
                esc.code_slice.start_line,
                esc.slm_verdict,
                esc.slm_confidence,
                esc.slm_rationale
            ));
        }
        head
    };
    for w in &packet.architecture_warnings {
        lines.push(format!(
            "[{}] {}:{}: {}",
            w.rule_id, w.file, w.line, w.message
        ));
    }
    for u in focus_units.iter().take(5) {
        lines.push(format!(
            "[REVIEW-FOCUS] {} ({}): {} (paired_asserts={})",
            u.symbol_path,
            u.file_range,
            u.focus_reasons.join(", "),
            u.paired_test_assertions.len()
        ));
    }
    if focus_units.len() > 5 {
        lines.push(format!(
            "... (+{} more formula focus units in frontier_packet)",
            focus_units.len() - 5
        ));
    }
    lines.join("\n") + "\n"
}

pub(super) const fn exit_code_from_u8(code: u8) -> RattleExitCode {
    match code {
        10 => RattleExitCode::TrustViolation,
        11 => RattleExitCode::ClippyForbid,
        13 => RattleExitCode::HackOrWeakTest,
        14 => RattleExitCode::MutationFailure,
        15 => RattleExitCode::MermaidMismatch,
        16 => RattleExitCode::SlmEscalation,
        _ => RattleExitCode::ArchOrAntipattern,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tramp_method_chain_runs_in_diff_scope() {
        use crate::audit::rattle_pipeline::{
            RattleCheckOptions, RattleScopeMode, run_rattle_check,
        };
        use crate::workspace::WorkspacePaths;
        use std::process::Command;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"tramp_m\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub mod svc;\n").unwrap();
        std::fs::write(
            tmp.path().join("src/svc.rs"),
            "pub struct Svc;\nimpl Svc {\n  pub fn entry(&self, v: i32) -> i32 { self.mid(v) }\n  fn mid(&self, v: i32) -> i32 { self.leaf(v) }\n  fn leaf(&self, v: i32) -> i32 { v + 1 }\n}\n",
        )
        .unwrap();
        for args in [
            vec!["init"],
            vec!["config", "user.email", "t@example.com"],
            vec!["config", "user.name", "t"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let st = Command::new("git")
                .args(&args)
                .current_dir(tmp.path())
                .status()
                .unwrap();
            assert!(st.success());
        }
        std::fs::write(
            tmp.path().join("src/svc.rs"),
            "pub struct Svc;\nimpl Svc {\n  pub fn entry(&self, v: i32) -> i32 { self.mid(v) }\n  fn mid(&self, v: i32) -> i32 { self.leaf(v) }\n  fn leaf(&self, v: i32) -> i32 { v + 2 }\n}\n",
        )
        .unwrap();
        let out = run_rattle_check(
            &WorkspacePaths::new(tmp.path(), None).unwrap(),
            &RattleCheckOptions {
                scope: RattleScopeMode::Diff,
                fast_ast_only: true,
                hook_exit_code: None,
                offline: true,
            },
        )
        .unwrap();
        assert_eq!(out.exit_code, 12, "stdout={}", out.stdout);
        assert!(out.stdout.contains("RG-COH-005"), "stdout={}", out.stdout);
    }

    #[test]
    fn format_failure_output_skips_log_write_in_stateless_mode() {
        use super::format_failure_output;
        use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};
        use crate::workspace::{ArtifactPersistence, WorkspacePaths};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let paths =
            WorkspacePaths::standalone(tmp.path(), None, None, ArtifactPersistence::Stateless)
                .unwrap();
        let cfg = RattleGateConfig::default();
        let diags: Vec<RattleDiagnostic> = (0..12)
            .map(|i| RattleDiagnostic {
                rule_id: "RG-TRUST-001".to_owned(),
                exit_code: RattleExitCode::TrustViolation.code(),
                file: "src/lib.rs".to_owned(),
                line: i + 1,
                col: 1,
                message: format!("violation {i}"),
                fix: "fix".to_owned(),
            })
            .collect();
        let out = format_failure_output(&paths, &cfg, RattleExitCode::TrustViolation, None, &diags);
        assert_eq!(out.exit_code, RattleExitCode::TrustViolation.code());
        assert!(
            out.stdout.contains("(+2 more omitted in stateless mode)"),
            "stdout={}",
            out.stdout
        );
        assert!(!tmp.path().join(".rattle-gate").exists());
    }
}
