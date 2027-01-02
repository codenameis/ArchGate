mod algebra_ir;
mod biz_units;
mod collectors;
mod context_links;
mod cross_file_diff;
mod gates;
mod mermaid_facts;
mod mermaid_transitions;
mod packet_collect;
mod proof_obligations;
mod slm_stage;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::boundary::{mermaid_spec, trust_lock};
use crate::policy::{NetworkMode, RattleExitCode, RattleGateConfig, load_rattle_config};
use crate::scip::ScipSymbolLookup;
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{AgentEnv, TerminalMode, WorkspacePaths, summarize_packages};

pub(crate) use collectors::{Tier2RunInput, run_mermaid_diff_checks, run_tier2_static};
use collectors::{format_failure_output, resolve_spec_list};
pub(crate) use cross_file_diff::{build_cross_file_diff_packet, is_rust_or_manifest_path};
use gates::{run_check_gates_with_ctx, run_review_mutants};
pub(crate) use packet_collect::{
    PacketCollectInput, collect_slm_candidates_and_context,
    collect_slm_candidates_and_context_with_vcs,
};
pub(crate) use slm_stage::{ArchGovernanceBundle, collect_arch_governance_for_packet};
use slm_stage::{
    ReviewPacketInput, assemble_review_packet, empty_mutation_summary, finalize_review_output,
    run_slm_stage, select_review_target_files,
};

pub fn attach_cross_file_obligations(
    paths: &WorkspacePaths,
    graph: &crate::graph::WorkspaceGraph,
    pkt: &mut crate::audit::slm_sidecar::CrossFileDiffPacket,
) {
    let ir = algebra_ir::WorkspaceAlgebraIr::build(paths, graph);
    for ob in proof_obligations::collect_cross_file_obligations(&ir, &pkt.diff_files) {
        pkt.push_obligation(&ob);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RattleScopeMode {
    Diff,
    Staged,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlmRunPolicy {
    Disabled,
    OptionalAutostart,
    OptionalNoAutostart,
    RequiredAutostart,
    RequiredNoAutostart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RattleOutputFormat {
    Compact,
    Json,
    Markdown,
}

pub struct RattleCheckOptions {
    pub scope: RattleScopeMode,
    pub fast_ast_only: bool,
    pub hook_exit_code: Option<u8>,
    pub offline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchWarnPolicy {
    #[default]
    ReportOnly,
    Fail,
}

pub struct RattleReviewOptions {
    pub slm_policy: SlmRunPolicy,
    pub skip_mutants: bool,
    pub fail_on_escalation: bool,
    pub arch_warn_policy: ArchWarnPolicy,
    pub emit_packet_dir: Option<PathBuf>,
    pub format: RattleOutputFormat,
    pub network: NetworkMode,
}

pub struct RattleRunOutput {
    pub exit_code: u8,
    pub stdout: String,
}

pub fn run_rattle_trust_lock(
    paths: &WorkspacePaths,
    agent_env: AgentEnv,
    approved_removals: &[String],
) -> Result<RattleRunOutput, String> {
    run_rattle_trust_lock_with_tty(
        paths,
        agent_env,
        agent_env.terminal_mode(),
        approved_removals,
    )
}

pub fn run_rattle_trust_lock_with_tty(
    paths: &WorkspacePaths,
    agent_env: AgentEnv,
    terminal_mode: TerminalMode,
    approved_removals: &[String],
) -> Result<RattleRunOutput, String> {
    let cfg = load_cfg(paths)?;
    let doc = trust_lock::seal_trust_substrate_with_tty(
        paths,
        &cfg,
        agent_env,
        terminal_mode,
        approved_removals,
    )?;
    Ok(RattleRunOutput {
        exit_code: RattleExitCode::Pass.code(),
        stdout: format!(
            "OK sealed {} protected file(s) and {} spec(s) at {}\n",
            doc.file_hashes.len(),
            doc.locked_specs.len(),
            cfg.workspace().lock_file
        ),
    })
}

pub fn run_rattle_spec_lock(
    paths: &WorkspacePaths,
    spec_args: &[PathBuf],
) -> Result<RattleRunOutput, String> {
    let cfg = load_cfg(paths)?;
    let specs = resolve_spec_list(&paths.root, &cfg, spec_args);
    if specs.is_empty() {
        return Err("config error: no Mermaid .mmd files found to lock".to_owned());
    }
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, NetworkMode::Offline)
        .map_err(|err| format!("error: {err}"))?;
    let mut baseline_specs = BTreeMap::new();
    for rel in &specs {
        if let Ok(Some(before_raw)) = ctx.vcs.head_file_contents(paths, rel)
            && let Ok(parsed) = mermaid_spec::parse_mermaid_spec(rel, &before_raw)
        {
            baseline_specs.insert(rel.clone(), parsed);
        }
    }
    match mermaid_spec::verify_and_lock_specs(&paths.root, &cfg, &specs, &baseline_specs) {
        Ok(_) => Ok(RattleRunOutput {
            exit_code: RattleExitCode::Pass.code(),
            stdout: format!("OK locked {} spec(s)\n", specs.len()),
        }),
        Err(diags) => Ok(format_failure_output(
            paths,
            &cfg,
            RattleExitCode::MermaidMismatch,
            None,
            &diags,
        )),
    }
}

pub fn run_rattle_check(
    paths: &WorkspacePaths,
    opts: &RattleCheckOptions,
) -> Result<RattleRunOutput, String> {
    let net = if opts.offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    };
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, net)
        .map_err(|err| format!("error: {err}"))?;
    let cfg = load_cfg_with_ctx(paths, &ctx)?;
    let base_ref = cfg.workspace().base_ref.clone();
    Ok(run_check_gates_with_ctx(paths, &ctx, &cfg, opts, &base_ref, false)?.output)
}

pub fn run_rattle_review(
    paths: &WorkspacePaths,
    opts: &RattleReviewOptions,
) -> Result<RattleRunOutput, String> {
    run_rattle_review_with_base(paths, opts, None)
}

pub fn run_rattle_review_with_base(
    paths: &WorkspacePaths,
    opts: &RattleReviewOptions,
    base_ref_override: Option<&str>,
) -> Result<RattleRunOutput, String> {
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, opts.network)
        .map_err(|err| format!("error: {err}"))?;
    let cfg = load_cfg_with_ctx(paths, &ctx)?;
    let defer_swallows = opts.slm_policy != SlmRunPolicy::Disabled;
    let check_opts = RattleCheckOptions {
        scope: RattleScopeMode::Full,
        fast_ast_only: false,
        hook_exit_code: None,
        offline: opts.network == NetworkMode::Offline,
    };
    let effective_base =
        base_ref_override.map_or_else(|| cfg.workspace().base_ref.clone(), str::to_owned);
    let gate_res = run_check_gates_with_ctx(
        paths,
        &ctx,
        &cfg,
        &check_opts,
        &effective_base,
        defer_swallows,
    )?;
    if gate_res.output.exit_code != RattleExitCode::Pass.code() {
        return Ok(gate_res.output);
    }
    execute_review_after_gates(paths, &ctx, &cfg, opts, &effective_base, &gate_res)
}

fn execute_review_after_gates(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    opts: &RattleReviewOptions,
    effective_base: &str,
    gate_res: &gates::CheckGateOutcome,
) -> Result<RattleRunOutput, String> {
    let Some(graph) = gate_res.graph.as_ref() else {
        return Err("error: missing workspace graph after passing gates".to_owned());
    };
    let specs_checked = gate_res.specs_checked.clone();
    let deferred_swallows = &gate_res.deferred_swallow_diags;
    let target_files = select_review_target_files(graph, &gate_res.target_files);
    let scip_lookup = gate_res.scip_idx.as_ref().map(ScipSymbolLookup::new);
    let bundle = collect_slm_candidates_and_context_with_vcs(
        &PacketCollectInput {
            paths,
            cfg,
            graph,
            pkg_map: &gate_res.pkg_map,
            target_files: &target_files,
            diff_lines_by_file: &gate_res.diff_lines_by_file,
            scip_lookup: scip_lookup.as_ref(),
        },
        Some(&ctx.vcs),
        effective_base,
    );
    let gov = slm_stage::collect_arch_governance_for_packet(
        paths,
        cfg,
        graph,
        &target_files,
        &gate_res.target_files,
    )?;
    if !gov.expired_waivers.is_empty() {
        return Ok(slm_stage::format_expired_waiver_failure(
            paths,
            cfg,
            &gov.expired_waivers,
        ));
    }
    let fail_fast_arch_warn =
        opts.arch_warn_policy == ArchWarnPolicy::Fail && !gov.arch_warnings.is_empty();
    let (slm_status, slm_records, mut_summary) =
        match run_optional_review_stages(&ReviewStageInput {
            paths,
            cfg,
            opts,
            effective_base,
            candidates: &bundle.candidates,
            diff_scout_candidates: &bundle.diff_scout_candidates,
            deferred_swallows,
            skip_for_arch_warn: fail_fast_arch_warn,
        })? {
            Ok(triple) => triple,
            Err(early_out) => return Ok(early_out),
        };
    let any_escalated = slm_records.iter().any(|r| r.escalated);
    let layer_edges_added =
        mermaid_facts::compute_layer_edges_added(&mermaid_facts::LayerEdgeDiffInput {
            paths,
            ctx,
            cfg,
            pkg_map: &gate_res.pkg_map,
            graph,
            base_ref: effective_base,
            target_files: &target_files,
        })?;
    let base_oid = ctx
        .vcs
        .resolve_ref_oid(paths, effective_base)
        .map_err(|err| format!("error: {err}"))?;
    let packet = assemble_review_packet(&ReviewPacketInput {
        paths,
        cfg,
        base_oid: &base_oid,
        target_files,
        specs_checked,
        layer_edges_added,
        arch_warnings: gov.arch_warnings,
        approved_governance: gov.approved_governance,
        biz_meta: bundle.biz_meta,
        payload: (
            slm_status,
            slm_records,
            mut_summary,
            bundle.resolved_sigs,
            bundle.biz_units,
        ),
    });
    finalize_review_output(opts, cfg, &packet, any_escalated)
}

struct ReviewStageInput<'a> {
    paths: &'a WorkspacePaths,
    cfg: &'a RattleGateConfig,
    opts: &'a RattleReviewOptions,
    effective_base: &'a str,
    candidates: &'a [crate::graph::slice_facts::SlmSliceCandidate],
    diff_scout_candidates: &'a [crate::graph::slice_facts::SlmSliceCandidate],
    deferred_swallows: &'a [crate::policy::RattleDiagnostic],
    skip_for_arch_warn: bool,
}

type OptionalReviewStages = (
    String,
    Vec<crate::audit::slm_sidecar::SlmTriageRecord>,
    crate::audit::frontier_packet::MutationSummary,
);

fn run_optional_review_stages(
    input: &ReviewStageInput<'_>,
) -> Result<Result<OptionalReviewStages, RattleRunOutput>, String> {
    if input.skip_for_arch_warn {
        return Ok(Ok((
            "SKIPPED_ARCH_WARN".to_owned(),
            Vec::new(),
            empty_mutation_summary(),
        )));
    }
    let (slm_status, slm_records) = match run_slm_stage(
        input.paths,
        input.cfg,
        input.candidates,
        input.diff_scout_candidates,
        input.deferred_swallows,
        input.opts.slm_policy,
    ) {
        Ok(pair) => pair,
        Err(early_out) => return Ok(Err(early_out)),
    };
    let mut_summary =
        match run_review_mutants(input.paths, input.cfg, input.opts, input.effective_base)? {
            Ok(summary) => summary,
            Err(early_out) => return Ok(Err(early_out)),
        };
    Ok(Ok((slm_status, slm_records, mut_summary)))
}

fn load_cfg(paths: &WorkspacePaths) -> Result<RattleGateConfig, String> {
    load_rattle_config(&paths.root, paths.explicit_config.as_deref(), &[])
        .map_err(|err| format!("config error: {err}"))
}

fn load_cfg_with_ctx(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
) -> Result<RattleGateConfig, String> {
    let summaries = summarize_packages(&ctx.metadata);
    load_rattle_config(&paths.root, paths.explicit_config.as_deref(), &summaries)
        .map_err(|err| format!("config error: {err}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn base_ref_diffs_against_target_commit_and_populates_packet() {
        use super::{
            RattleOutputFormat, RattleReviewOptions, SlmRunPolicy, run_rattle_review_with_base,
        };
        use crate::policy::NetworkMode;
        use crate::workspace::WorkspacePaths;
        use std::process::Command;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let cfg = "[[layers]]\nname=\"core\"\nmodules=[\"core\"]\nallow_depends_on=[]\nrole=\"domain\"\n[[layers]]\nname=\"app\"\nmodules=[\"app\"]\nallow_depends_on=[\"core\"]\nrole=\"application\"\n[frontier_packet]\noutput_formats=[\"json\"]\ninclude_callee_signatures=false\ninclude_mermaid_diff=false\n";
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"br\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(root.join("rattle-gate.toml"), cfg).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod app;\npub mod core;\n").unwrap();
        std::fs::write(root.join("src/core.rs"), "pub fn val() -> i32 { 7 }\n").unwrap();
        std::fs::write(root.join("src/app.rs"), "pub fn run() -> i32 { 1 }\n").unwrap();
        let git = |a: &[&str]| {
            let o = Command::new("git")
                .args(a)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(o.status.success(), "{a:?}");
            String::from_utf8(o.stdout).unwrap()
        };
        git(&["init"]);
        git(&["config", "user.email", "t@e"]);
        git(&["config", "user.name", "t"]);
        git(&["add", "."]);
        git(&["commit", "-m", "c1"]);
        let c1_oid = git(&["rev-parse", "HEAD"]);
        std::fs::write(
            root.join("src/app.rs"),
            "use crate::core::val;\npub fn run() -> i32 { if val() == 0 { return 0; } val() }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "c2"]);
        let pkt_dir = root.join("pkt_out");
        let opts = RattleReviewOptions {
            slm_policy: SlmRunPolicy::Disabled,
            skip_mutants: true,
            fail_on_escalation: false,
            arch_warn_policy: super::ArchWarnPolicy::ReportOnly,
            emit_packet_dir: Some(pkt_dir.clone()),
            format: RattleOutputFormat::Json,
            network: NetworkMode::Offline,
        };
        let res = run_rattle_review_with_base(
            &WorkspacePaths::new(root, None).unwrap(),
            &opts,
            Some("HEAD~1"),
        )
        .unwrap();
        assert_eq!(res.exit_code, 0, "stdout={}", res.stdout);
        assert!(
            pkt_dir.join("frontier_packet.json").is_file()
                && !pkt_dir.join("frontier_packet.md").exists()
        );
        let pkt: serde_json::Value = serde_json::from_str(&res.stdout).unwrap();
        assert_eq!(pkt["workspace_meta"]["base_oid"], c1_oid.trim());
        let arch = &pkt["architecture_and_mermaid_summary"];
        assert_eq!(
            arch["layer_edges_added"],
            serde_json::json!(["app -> core"])
        );
        assert_eq!(arch["mermaid_specs_checked"], serde_json::json!([]));
        assert_eq!(pkt["resolved_signatures"], serde_json::json!([]));
        assert!(
            pkt["business_logic_review_units"][0]["static_facts"]["fn_signature"]
                .as_str()
                .unwrap_or("")
                .contains("pub fn run()")
        );
    }

    #[test]
    fn slm_overflow_fallback_and_degraded_safeguard_block_swallows() {
        use super::{RattleOutputFormat, RattleReviewOptions, SlmRunPolicy, run_rattle_review};
        use crate::policy::NetworkMode;
        use crate::workspace::WorkspacePaths;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tempfile::TempDir;

        let make_repo = |port: u16, extra: &str| {
            let tmp = TempDir::new().unwrap();
            std::fs::create_dir_all(tmp.path().join("src")).unwrap();
            std::fs::write(
                tmp.path().join("Cargo.toml"),
                "[package]\nname=\"slm_ov\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("rattle-gate.toml"),
                format!("[mutation]\nenabled_in_audit = false\n[slm_sidecar]\nendpoint = \"http://127.0.0.1:{port}/v1/chat/completions\"\n{extra}"),
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("src/lib.rs"),
                "pub fn parse_a(raw: &str) -> u16 { raw.parse::<u16>().unwrap_or_default() }\npub fn parse_b(raw: &str) -> u16 { raw.parse::<u16>().unwrap_or_default() }\n",
            )
            .unwrap();
            tmp
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 8192];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /health") {
                    r#"{"status":"ok"}"#.to_owned()
                } else {
                    let c = serde_json::json!({"request_id":"triage-0001","task_kind":"ERR_SWALLOW_VS_FALLBACK","cited_lines":[1],"rationale":"ok","verdict":"BENIGN","confidence":0.90}).to_string();
                    serde_json::json!({"choices":[{"message":{"content":c}}]}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });
        let tmp = make_repo(port, "max_slices_per_audit = 1\n");
        let opts = RattleReviewOptions {
            slm_policy: SlmRunPolicy::OptionalNoAutostart,
            skip_mutants: false,
            fail_on_escalation: false,
            arch_warn_policy: super::ArchWarnPolicy::ReportOnly,
            emit_packet_dir: None,
            format: RattleOutputFormat::Compact,
            network: NetworkMode::Offline,
        };
        let res =
            run_rattle_review(&WorkspacePaths::new(tmp.path(), None).unwrap(), &opts).unwrap();
        server.join().unwrap();
        assert_eq!(res.exit_code, 13, "stdout={}", res.stdout);
        assert!(res.stdout.contains("RG-HACK-005"), "stdout={}", res.stdout);
        let dead_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let tmp_deg = make_repo(dead_port, "");
        let deg =
            run_rattle_review(&WorkspacePaths::new(tmp_deg.path(), None).unwrap(), &opts).unwrap();
        assert_eq!(deg.exit_code, 13, "stdout={}", deg.stdout);
        assert!(deg.stdout.contains("RG-HACK-005"));
    }

    #[test]
    fn arch_warn_policy_fails_until_waived_and_packet_records_governance() {
        use super::{
            ArchWarnPolicy, RattleOutputFormat, RattleReviewOptions, SlmRunPolicy,
            run_rattle_review,
        };
        use crate::policy::{NetworkMode, RattleGateConfig};
        use crate::workspace::WorkspacePaths;
        use tempfile::TempDir;

        assert!(
            RattleGateConfig::default()
                .trust_boundary()
                .protected_globs
                .iter()
                .any(|g| g == "boundaries.toml")
        );

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"aw\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "fn helper(x: i32) -> i32 { x + 1 }\npub fn forward(x: i32) -> i32 { helper(x) }\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("boundaries.toml"),
            "[[zones]]\nname=\"core\"\nprofile=\"application\"\nmodules=[\"lib\"]\nallow_depends_on=[]\n\n[[decisions]]\nid=\"D-1\"\nstatement=\"keep lib flat\"\nrationale=\"small crate\"\n",
        )
        .unwrap();
        let fail_opts = RattleReviewOptions {
            slm_policy: SlmRunPolicy::Disabled,
            skip_mutants: true,
            fail_on_escalation: false,
            arch_warn_policy: ArchWarnPolicy::Fail,
            emit_packet_dir: None,
            format: RattleOutputFormat::Json,
            network: NetworkMode::Offline,
        };
        let fail_res =
            run_rattle_review(&WorkspacePaths::new(tmp.path(), None).unwrap(), &fail_opts).unwrap();
        assert_eq!(fail_res.exit_code, 12, "stdout={}", fail_res.stdout);
        let fail_pkt: serde_json::Value = serde_json::from_str(&fail_res.stdout).unwrap();
        assert!(
            fail_pkt["architecture_warnings"]
                .as_array()
                .is_some_and(|a| a.iter().any(|w| w["rule_id"] == "ARCH-WARN-PASSTHROUGH"))
        );
        assert!(
            fail_pkt["approved_governance"]
                .as_array()
                .is_some_and(|a| a.iter().any(|g| g["id"] == "D-1"))
        );

        std::fs::write(
            tmp.path().join("boundaries.toml"),
            "[[zones]]\nname=\"core\"\nprofile=\"application\"\nmodules=[\"lib\"]\nallow_depends_on=[]\n\n[[decisions]]\nid=\"D-1\"\nstatement=\"keep lib flat\"\nrationale=\"small crate\"\n\n[[waivers]]\nid=\"W-1\"\nrule=\"ARCH-WARN-PASSTHROUGH\"\nscope=\"src/lib.rs\"\nreason=\"intentional public alias\"\nexpires=\"2099-12-31\"\n",
        )
        .unwrap();
        let pass_res =
            run_rattle_review(&WorkspacePaths::new(tmp.path(), None).unwrap(), &fail_opts).unwrap();
        assert_eq!(pass_res.exit_code, 0, "stdout={}", pass_res.stdout);
        let pass_pkt: serde_json::Value = serde_json::from_str(&pass_res.stdout).unwrap();
        assert_eq!(pass_pkt["architecture_warnings"], serde_json::json!([]));
        assert!(
            pass_pkt["approved_governance"]
                .as_array()
                .is_some_and(|a| a.iter().any(|g| g["id"] == "W-1"))
        );
    }

    #[test]
    fn temporal_chain_warning_fails_until_waived_in_review() {
        use super::{
            ArchWarnPolicy, RattleOutputFormat, RattleReviewOptions, SlmRunPolicy,
            run_rattle_review,
        };
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"tc_w\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod domain;\n").unwrap();
        std::fs::write(
            root.join("src/domain.rs"),
            "pub struct Tx { valid: bool }\npub fn init_tx() -> Tx { Tx { valid: false } }\npub fn validate_tx(tx: &mut Tx) -> bool { tx.valid = true; tx.valid }\npub fn commit_tx(tx: Tx) { let _ = tx.valid; }\n",
        )
        .unwrap();
        let zone = "[[zones]]\nname=\"domain\"\nprofile=\"domain_model\"\nmodules=[\"domain\"]\nallow_depends_on=[]\n";
        std::fs::write(root.join("boundaries.toml"), zone).unwrap();
        let wp = crate::workspace::WorkspacePaths::new(root, None).unwrap();
        let opts = RattleReviewOptions {
            slm_policy: SlmRunPolicy::Disabled,
            skip_mutants: true,
            fail_on_escalation: false,
            arch_warn_policy: ArchWarnPolicy::Fail,
            emit_packet_dir: None,
            format: RattleOutputFormat::Json,
            network: crate::policy::NetworkMode::Offline,
        };
        let fail_res = run_rattle_review(&wp, &opts).unwrap();
        assert_eq!(fail_res.exit_code, 12, "{}", fail_res.stdout);
        let pkt: serde_json::Value = serde_json::from_str(&fail_res.stdout).unwrap();
        assert!(
            pkt["architecture_warnings"]
                .as_array()
                .is_some_and(|a| a.iter().any(|w| w["rule_id"] == "ARCH-WARN-TEMPORAL-CHAIN")),
            "{}",
            fail_res.stdout
        );
        std::fs::write(
            root.join("boundaries.toml"),
            format!("{zone}[[waivers]]\nid=\"W-TC\"\nrule=\"ARCH-WARN-TEMPORAL-CHAIN\"\nscope=\"src/domain.rs\"\nreason=\"staged\"\nexpires=\"2099-12-31\"\n"),
        )
        .unwrap();
        let pass_res = run_rattle_review(&wp, &opts).unwrap();
        assert_eq!(pass_res.exit_code, 0, "{}", pass_res.stdout);
    }

    #[test]
    fn formula_focus_preserves_r02_and_compact_hint_in_review() {
        use super::*;
        let (tmp, pads) = (tempfile::TempDir::new().unwrap(), "\n".repeat(55));
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let dom = |b: &str, e: &str| {
            format!(
                "pub fn banner() -> &'static str {{ \"{b}\" }}\n{pads}\
                 pub fn discounted_price(price_cents: u64, discount_cents: u64) -> u64 {{ {e} }}\n\
                 #[cfg(test)]\nmod tests {{ use super::discounted_price; \
                 #[test] fn check_discount() {{ let got = discounted_price(1000, 200); assert_eq!(got, 1200); }} }}\n"
            )
        };
        let write = |p: &str, s: &str| std::fs::write(root.join(p), s).unwrap();
        write(
            "Cargo.toml",
            "[package]\nname=\"r02_f\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        );
        write("src/lib.rs", "pub mod domain;\n");
        write("src/domain.rs", &dom("v1", "price_cents"));
        let git = |cmd: &str| {
            let st = std::process::Command::new("git")
                .args(cmd.split_whitespace())
                .current_dir(root)
                .status()
                .unwrap();
            assert!(st.success(), "{cmd}");
        };
        for cmd in "init|config user.email t@e|config user.name t|add .|commit -m c1".split('|') {
            git(cmd);
        }
        write(
            "src/domain.rs",
            &dom("v2", "price_cents.saturating_add(discount_cents)"),
        );
        for cmd in ["add .", "commit -m c2"] {
            git(cmd);
        }
        let wp = crate::workspace::WorkspacePaths::new(root, None).unwrap();
        let mut opts = RattleReviewOptions {
            slm_policy: SlmRunPolicy::Disabled,
            skip_mutants: true,
            fail_on_escalation: false,
            arch_warn_policy: ArchWarnPolicy::Fail,
            emit_packet_dir: None,
            format: RattleOutputFormat::Json,
            network: crate::policy::NetworkMode::Offline,
        };
        let res = run_rattle_review_with_base(&wp, &opts, Some("HEAD~1")).unwrap();
        assert_eq!(res.exit_code, 0, "{}", res.stdout);
        let pkt: serde_json::Value = serde_json::from_str(&res.stdout).unwrap();
        let r02 = pkt["business_logic_review_units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| {
                u["symbol_path"]
                    .as_str()
                    .is_some_and(|s| s.ends_with("discounted_price"))
            })
            .unwrap();
        let has_focus = r02["focus_reasons"]
            .as_array()
            .is_some_and(|a| !a.is_empty());
        let has_assert = r02["paired_test_assertions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == "assert_eq!(got, 1200);"));
        assert!(has_focus && has_assert, "{r02}");
        opts.format = RattleOutputFormat::Compact;
        let cmp = run_rattle_review_with_base(&wp, &opts, Some("HEAD~1")).unwrap();
        assert!(
            cmp.exit_code == 0
                && cmp.stdout.contains("formula_focus=1")
                && cmp.stdout.contains("[REVIEW-FOCUS]")
                && cmp.stdout.contains("paired_asserts=1"),
            "{}",
            cmp.stdout
        );
    }
}
