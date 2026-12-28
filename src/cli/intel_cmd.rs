use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::audit::contract::{
    ContractOptions, build_file_contract, build_workspace_map, render_contract_text,
    render_map_mermaid, render_map_text,
};
use crate::audit::infer::{InferGranularity, InferOptions, run_infer};
use crate::audit::vet::{VetFinding, VetOptions, VetReport, run_vet};
use crate::workspace::{self, AgentEnv, PrivilegedAction, WorkspacePaths};

use super::analysis_args::{CliGitMode, network_mode};

pub(super) struct IntelOutput {
    pub(super) exit_code: u8,
    pub(super) stdout: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliInferGranularity {
    Auto,
    Crate,
    Module,
}

impl From<CliInferGranularity> for InferGranularity {
    fn from(value: CliInferGranularity) -> Self {
        match value {
            CliInferGranularity::Auto => Self::Auto,
            CliInferGranularity::Crate => Self::Crate,
            CliInferGranularity::Module => Self::Module,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliOutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliMapFormat {
    Text,
    Mermaid,
    Json,
}

#[derive(Debug, Args)]
pub(super) struct InferArgs {
    #[arg(long)]
    write: bool,
    #[arg(long)]
    force: bool,
    #[arg(long, value_enum, default_value_t = CliInferGranularity::Auto)]
    by: CliInferGranularity,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl InferArgs {
    pub(super) const fn writes_file(&self) -> bool {
        self.write
    }
}

#[derive(Debug, Args)]
pub(super) struct VetArgs {
    #[arg(long, value_enum, default_value_t = CliOutputFormat::Text)]
    format: CliOutputFormat,
    #[arg(long, default_value_t = 90, value_name = "DAYS")]
    window_days: u32,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

#[derive(Debug, Args)]
pub(super) struct ContractArgs {
    #[arg(value_name = "FILE")]
    file: PathBuf,
    #[arg(long, value_enum, default_value_t = CliOutputFormat::Text)]
    format: CliOutputFormat,
    #[arg(long, default_value_t = 90, value_name = "DAYS")]
    window_days: u32,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

#[derive(Debug, Args)]
pub(super) struct MapArgs {
    #[arg(long, value_enum, default_value_t = CliMapFormat::Text)]
    format: CliMapFormat,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

pub(super) fn run_infer_cmd(
    paths: &WorkspacePaths,
    args: &InferArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> Result<IntelOutput, String> {
    let target = paths
        .explicit_config
        .as_deref()
        .unwrap_or(&paths.boundaries_toml);
    if args.write && target.exists() {
        if !args.force {
            return Err(format!(
                "error: {} already exists (pass --force to overwrite)",
                target.display()
            ));
        }
        agent_env
            .check_privileged_action(PrivilegedAction::InitForce)
            .map_err(|err| format!("error: {err}"))?;
    }

    let opts = InferOptions {
        granularity: args.by.into(),
        git_mode: args.git.into(),
        network: network_mode(offline),
    };
    let rep = run_infer(paths, &opts).map_err(|err| format!("error: {err}"))?;

    if args.write {
        workspace::write_bytes_atomic(target, rep.toml.as_bytes())
            .map_err(|err| format!("error: {err}"))?;
        return Ok(IntelOutput {
            exit_code: 0,
            stdout: format!(
                "wrote {} (granularity={}, zones={}, cycles={})\n",
                target.display(),
                rep.granularity,
                rep.zones.len(),
                rep.cycles.len()
            ),
        });
    }

    Ok(IntelOutput {
        exit_code: 0,
        stdout: rep.toml,
    })
}

pub(super) fn run_vet_cmd(
    paths: &WorkspacePaths,
    args: &VetArgs,
    offline: bool,
) -> Result<IntelOutput, String> {
    let opts = VetOptions {
        window_days: args.window_days,
        git_mode: args.git.into(),
        network: network_mode(offline),
        today_ymd: None,
    };
    let rep = run_vet(paths, &opts).map_err(|err| format!("error: {err}"))?;

    let stdout = match args.format {
        CliOutputFormat::Json => {
            let mut line = serde_json::to_string(&rep).map_err(|err| format!("error: {err}"))?;
            line.push('\n');
            line
        }
        CliOutputFormat::Text => render_vet_text(&rep),
    };
    Ok(IntelOutput {
        exit_code: 0,
        stdout,
    })
}

pub(super) fn run_contract_cmd(
    paths: &WorkspacePaths,
    args: &ContractArgs,
    offline: bool,
) -> Result<IntelOutput, String> {
    let opts = ContractOptions {
        window_days: args.window_days,
        git_mode: args.git.into(),
        network: network_mode(offline),
    };
    let target = args.file.to_string_lossy();
    let contract =
        build_file_contract(paths, &target, &opts).map_err(|err| format!("error: {err}"))?;
    let stdout = match args.format {
        CliOutputFormat::Json => {
            let mut line =
                serde_json::to_string(&contract).map_err(|err| format!("error: {err}"))?;
            line.push('\n');
            line
        }
        CliOutputFormat::Text => render_contract_text(&contract),
    };
    Ok(IntelOutput {
        exit_code: 0,
        stdout,
    })
}

pub(super) fn run_map_cmd(
    paths: &WorkspacePaths,
    args: &MapArgs,
    offline: bool,
) -> Result<IntelOutput, String> {
    let map = build_workspace_map(paths, args.git.into(), network_mode(offline))
        .map_err(|err| format!("error: {err}"))?;
    let stdout = match args.format {
        CliMapFormat::Text => render_map_text(&map),
        CliMapFormat::Mermaid => render_map_mermaid(&map),
        CliMapFormat::Json => {
            let mut line = serde_json::to_string(&map).map_err(|err| format!("error: {err}"))?;
            line.push('\n');
            line
        }
    };
    Ok(IntelOutput {
        exit_code: 0,
        stdout,
    })
}

fn render_vet_text(rep: &VetReport) -> String {
    try_render_vet_text(rep).unwrap_or_default()
}

fn try_render_vet_text(rep: &VetReport) -> Result<String, std::fmt::Error> {
    let mode = match rep.policy_mode {
        crate::policy::PolicyMode::Explicit => "explicit",
        crate::policy::PolicyMode::ZeroConfig => "zero_config",
    };
    let mut out = String::new();
    writeln!(
        out,
        "archgate vet: status={} mode={mode} zones={} mapped={} unowned={} stale_refs={} stale_allows={} one_way={} cross_cochange={} waivers={}",
        rep.status,
        rep.zones,
        rep.mapped_units,
        rep.unowned.len(),
        rep.stale_refs.len(),
        rep.stale_allows.len(),
        rep.one_way_candidates.len(),
        rep.cross_zone_cochanges.len(),
        rep.waiver_findings.len(),
    )?;
    append_vet_section(&mut out, "unowned", &rep.unowned)?;
    append_vet_section(&mut out, "stale_refs", &rep.stale_refs)?;
    append_vet_section(&mut out, "stale_allows", &rep.stale_allows)?;
    append_vet_section(&mut out, "one_way", &rep.one_way_candidates)?;
    append_vet_section(&mut out, "cross_cochange", &rep.cross_zone_cochanges)?;
    append_vet_section(&mut out, "waivers", &rep.waiver_findings)?;
    Ok(out)
}

fn append_vet_section(
    out: &mut String,
    title: &str,
    items: &[VetFinding],
) -> Result<(), std::fmt::Error> {
    if items.is_empty() {
        return Ok(());
    }
    writeln!(out, "[{title}]")?;
    for f in items {
        writeln!(
            out,
            "  - [{}] {} ({}) - {} (fix: {})",
            f.rule_id, f.target, f.severity, f.detail, f.suggestion
        )?;
    }
    Ok(())
}
