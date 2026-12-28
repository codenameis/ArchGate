use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::audit;
use crate::boundary::{self, BoundaryOptions};
use crate::compressor::{self, FastOptions};
use crate::scaffold::{self, ScaffoldMode};
use crate::vcs::{self, WorkspaceContext};
use crate::workspace::{
    AgentEnv, ArtifactPersistence, PrivilegedAction, TerminalMode, WorkspacePaths,
    strip_windows_verbatim_prefix,
};

use super::analysis_args::{AuditArgs, DenyArgs, FastArgs, VerifyArgs};
use super::args::{BoundaryArgs, Command, InitArgs};
use super::rattle_cmd::rattle_out;
use super::{
    intel_cmd, rattle_check_cmd, rattle_cmd, rattle_review_cmd, rattle_trust_cmd, report_cmd,
    scan_cmd,
};

pub(super) struct GlobalCliOpts<'a> {
    pub(super) root: &'a Path,
    pub(super) config: Option<PathBuf>,
    pub(super) baseline: Option<PathBuf>,
    pub(super) offline: bool,
    pub(super) force_stateless: bool,
    pub(super) terminal_mode: TerminalMode,
}

pub(super) struct CommandOutput {
    exit_code: u8,
    stdout: String,
    stderr: String,
}

impl CommandOutput {
    const fn new(exit_code: u8, stdout: String, stderr: String) -> Self {
        Self {
            exit_code,
            stdout,
            stderr,
        }
    }
    fn from_parts(p: (u8, String, String)) -> Self {
        Self::new(p.0, p.1, p.2)
    }

    pub(super) const fn exit_code(&self) -> u8 {
        self.exit_code
    }

    pub(super) fn stdout(&self) -> &str {
        &self.stdout
    }

    pub(super) fn stderr(&self) -> &str {
        &self.stderr
    }
}

#[derive(Serialize)]
struct InitSummary {
    created: Vec<String>,
    updated: Vec<String>,
    skipped: Vec<String>,
}

pub(super) fn run_subcommand(opts: &GlobalCliOpts<'_>, command: &Command) -> CommandOutput {
    match command {
        Command::Scan(a) => dispatch_standalone(opts, a.path.as_deref(), |p| {
            scan_cmd::run_scan(p, a, opts.offline).map(|o| (o.exit_code, o.stdout))
        }),
        Command::Report(a) => dispatch_standalone(opts, a.path.as_deref(), |p| {
            report_cmd::run_report(p, a, opts.offline).map(|o| (o.exit_code, o.stdout))
        }),
        _ => dispatch_workspace_cmd(opts, command),
    }
}

fn command_explicitly_writes_repo(command: &Command) -> bool {
    match command {
        Command::Init(_) | Command::SpecLock(_) | Command::TrustLock(_) | Command::Hook(_) => true,
        Command::Boundary(a) => {
            a.baseline_action() == crate::boundary::BoundaryBaselineAction::Write
                || a.snapshot_update_requested()
        }
        Command::Audit(a) => a.writes_baseline(),
        Command::Infer(a) => a.writes_file(),
        _ => false,
    }
}

fn dispatch_workspace_cmd(opts: &GlobalCliOpts<'_>, command: &Command) -> CommandOutput {
    let resolved_cfg = resolve_cli_optional_path(opts.root, opts.config.clone());
    let resolved_base = resolve_cli_optional_path(opts.root, opts.baseline.clone());
    let force_stateless = opts.force_stateless || WorkspacePaths::env_forces_stateless();
    let mut paths = match WorkspacePaths::new(opts.root, resolved_cfg.clone()) {
        Ok(p) => p.with_baseline(resolved_base.clone()),
        Err(err) => {
            return err_output(&format!(
                "error: invalid workspace root {}: {err}",
                opts.root.display()
            ));
        }
    };
    if force_stateless {
        paths = paths.with_persistence(ArtifactPersistence::Stateless);
    } else if !paths.is_harness_initialized() && !command_explicitly_writes_repo(command) {
        paths = match WorkspacePaths::standalone(
            opts.root,
            resolved_cfg,
            resolved_base,
            ArtifactPersistence::ExternalCache,
        ) {
            Ok(p) => p,
            Err(err) => {
                return err_output(&format!(
                    "error: invalid workspace root {}: {err}",
                    opts.root.display()
                ));
            }
        };
    }

    if let Some(err) = validate_explicit_files(&paths) {
        return err;
    }

    let agent_env = AgentEnv::from_process_env();
    match command {
        Command::Scan(_) | Command::Report(_) => {
            err_output("error: unreachable standalone dispatch")
        }
        Command::Infer(args) => {
            match intel_cmd::run_infer_cmd(&paths, args, agent_env, opts.offline) {
                Ok(out) => CommandOutput::new(out.exit_code, out.stdout, String::new()),
                Err(msg) => err_output(&msg),
            }
        }
        Command::Vet(args) => match intel_cmd::run_vet_cmd(&paths, args, opts.offline) {
            Ok(out) => CommandOutput::new(out.exit_code, out.stdout, String::new()),
            Err(msg) => err_output(&msg),
        },
        Command::Contract(args) => match intel_cmd::run_contract_cmd(&paths, args, opts.offline) {
            Ok(out) => CommandOutput::new(out.exit_code, out.stdout, String::new()),
            Err(msg) => err_output(&msg),
        },
        Command::Map(args) => match intel_cmd::run_map_cmd(&paths, args, opts.offline) {
            Ok(out) => CommandOutput::new(out.exit_code, out.stdout, String::new()),
            Err(msg) => err_output(&msg),
        },
        Command::Init(args) => run_init(&paths, args, agent_env, opts.offline),
        Command::Boundary(args) => run_boundary_cmd(&mut paths, args, agent_env, opts.offline),
        Command::Fast(args) => run_fast_cmd(&paths, args, agent_env, opts.offline),
        Command::Verify(args) => run_verify_cmd(&paths, args, agent_env, opts.offline),
        Command::Mutants(args) => {
            match compressor::run_mutants_check(&paths, &args.to_mutants_options(opts.offline)) {
                Ok(res) => CommandOutput {
                    exit_code: res.exit_code,
                    stdout: res.output,
                    stderr: String::new(),
                },
                Err(err) => err_output(&format!("error: {err}")),
            }
        }
        Command::Audit(args) => run_audit_cmd(&paths, args, agent_env, opts.offline),
        Command::Deny(args) => run_deny_cmd(&paths, args, opts.offline),
        Command::Check(args) => CommandOutput::from_parts(rattle_out(
            rattle_check_cmd::run_check_cmd(&paths, args, opts.offline),
        )),
        Command::SpecLock(args) => {
            CommandOutput::from_parts(rattle_out(rattle_cmd::run_spec_lock_cmd(&paths, args)))
        }
        Command::TrustLock(args) => CommandOutput::from_parts(rattle_out(
            rattle_trust_cmd::run_trust_lock_cmd(&paths, args, agent_env, opts.terminal_mode),
        )),
        Command::Review(args) => CommandOutput::from_parts(rattle_out(
            rattle_review_cmd::run_review_cmd(&paths, args, opts.offline),
        )),
        Command::Hook(_) => err_output("error: hook command routed through wrong dispatcher"),
    }
}

fn dispatch_standalone(
    opts: &GlobalCliOpts<'_>,
    explicit_root: Option<&Path>,
    run: impl FnOnce(&WorkspacePaths) -> Result<(u8, String), String>,
) -> CommandOutput {
    let target_root = explicit_root.unwrap_or(opts.root);
    let force_stateless = opts.force_stateless || WorkspacePaths::env_forces_stateless();
    let cache = if force_stateless {
        ArtifactPersistence::Stateless
    } else {
        ArtifactPersistence::ExternalCache
    };
    let resolved_cfg = resolve_cli_optional_path(target_root, opts.config.clone());
    let resolved_base = resolve_cli_optional_path(target_root, opts.baseline.clone());
    let paths = match WorkspacePaths::standalone(target_root, resolved_cfg, resolved_base, cache) {
        Ok(p) => p,
        Err(err) => {
            return err_output(&format!(
                "error: invalid workspace root {}: {err}",
                target_root.display()
            ));
        }
    };
    if let Some(err) = validate_explicit_files(&paths) {
        return err;
    }
    match run(&paths) {
        Ok((code, stdout)) => CommandOutput::new(code, stdout, String::new()),
        Err(msg) => err_output(&msg),
    }
}

fn validate_explicit_files(paths: &WorkspacePaths) -> Option<CommandOutput> {
    if let Some(cfg) = &paths.explicit_config
        && !cfg.is_file()
    {
        return Some(err_output(&format!(
            "error: explicit boundaries config file not found: {}",
            cfg.display()
        )));
    }
    if let Some(base) = &paths.explicit_baseline
        && !base.is_file()
    {
        return Some(err_output(&format!(
            "error: explicit baseline file not found: {}",
            base.display()
        )));
    }
    None
}

fn resolve_cli_optional_path(root: &Path, raw: Option<PathBuf>) -> Option<PathBuf> {
    raw.map(|path| {
        if path.is_relative()
            && !root.join(&path).exists()
            && path.is_file()
            && let Ok(canon) = std::fs::canonicalize(&path)
        {
            return strip_windows_verbatim_prefix(canon);
        }
        path
    })
}

fn run_init(
    paths: &WorkspacePaths,
    args: &InitArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> CommandOutput {
    let opts = args.to_scaffold_options(agent_env);
    let mut res = match scaffold::run_init(paths, &opts) {
        Ok(r) => r,
        Err(err) => return err_output(&format!("error: {err}")),
    };

    if args.infer_boundaries()
        && opts.mode == ScaffoldMode::Write
        && (res.created.iter().any(|p| p == "boundaries.toml")
            || opts.overwrite == crate::scaffold::OverwritePolicy::Force)
    {
        let infer_opts = crate::audit::infer::InferOptions {
            network: super::analysis_args::network_mode(offline),
            ..crate::audit::infer::InferOptions::default()
        };
        match crate::audit::infer::run_infer(paths, &infer_opts) {
            Ok(rep) => {
                if let Err(err) = crate::workspace::write_bytes_atomic(
                    &paths.boundaries_toml,
                    rep.toml.as_bytes(),
                ) {
                    return err_output(&format!("error: {err}"));
                }
                if !res.created.iter().any(|p| p == "boundaries.toml")
                    && !res.updated.iter().any(|p| p == "boundaries.toml")
                {
                    res.updated.push("boundaries.toml".to_owned());
                }
                res.skipped.retain(|p| p != "boundaries.toml");
            }
            Err(err) => return err_output(&format!("error: {err}")),
        }
    }

    if opts.mode == ScaffoldMode::Check {
        let stdout = if res.drifted.is_empty() {
            "OK\n".to_owned()
        } else {
            let mut lines = String::new();
            for drifted in &res.drifted {
                lines.push_str("DRIFT ");
                lines.push_str(drifted);
                lines.push('\n');
            }
            lines
        };
        return CommandOutput {
            exit_code: res.exit_code,
            stdout,
            stderr: String::new(),
        };
    }

    let summary = InitSummary {
        created: res.created,
        updated: res.updated,
        skipped: res.skipped,
    };
    match serde_json::to_string(&summary) {
        Ok(mut line) => {
            line.push('\n');
            CommandOutput {
                exit_code: res.exit_code,
                stdout: line,
                stderr: String::new(),
            }
        }
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn run_boundary_cmd(
    paths: &mut WorkspacePaths,
    args: &BoundaryArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> CommandOutput {
    if let Some(scope_path) = args.scope_path() {
        paths.scope_contract = if scope_path.is_relative() {
            paths.root.join(scope_path)
        } else {
            scope_path.clone()
        };
    }
    let opts = args.to_boundary_options(agent_env, offline);
    match boundary::run_boundary_with_baseline(paths, &opts, args.baseline_action()) {
        Ok(res) => CommandOutput {
            exit_code: res.exit_code,
            stdout: res.output,
            stderr: String::new(),
        },
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn run_fast_cmd(
    paths: &WorkspacePaths,
    args: &FastArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> CommandOutput {
    let boundary_opts = args.to_boundary_options(agent_env, offline);
    let fast_opts = args.to_fast_options(agent_env, offline);
    let (permit, ctx) = match boundary::prepare_boundary_context(
        paths,
        &boundary_opts,
        crate::boundary::BoundaryBaselineAction::Apply,
    ) {
        Ok(res) => res,
        Err(err) => return err_output(&format!("error: {err}")),
    };
    run_fast_pipeline_with_ctx(paths, &boundary_opts, &fast_opts, &ctx, &permit)
}

fn run_verify_cmd(
    paths: &WorkspacePaths,
    args: &VerifyArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> CommandOutput {
    let boundary_opts = args.to_boundary_options(agent_env, offline);
    let fast_opts = args.to_fast_options(agent_env, offline);
    let verify_opts = args.to_verify_options(agent_env, offline);
    let (permit, ctx) = match boundary::prepare_boundary_context(
        paths,
        &boundary_opts,
        crate::boundary::BoundaryBaselineAction::Apply,
    ) {
        Ok(res) => res,
        Err(err) => return err_output(&format!("error: {err}")),
    };
    let fast_out = run_fast_pipeline_with_ctx(paths, &boundary_opts, &fast_opts, &ctx, &permit);
    if fast_out.exit_code != 0 {
        return fast_out;
    }
    match compressor::run_verify_checks_with_ctx(paths, &verify_opts, &ctx) {
        Ok(res) => CommandOutput {
            exit_code: res.exit_code,
            stdout: res.output,
            stderr: String::new(),
        },
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn run_fast_pipeline_with_ctx(
    paths: &WorkspacePaths,
    boundary_opts: &BoundaryOptions,
    fast_opts: &FastOptions,
    ctx: &WorkspaceContext,
    permit: &boundary::BoundaryPermit,
) -> CommandOutput {
    let b_res = match boundary::run_boundary_with_ctx(
        paths,
        boundary_opts,
        crate::boundary::BoundaryBaselineAction::Apply,
        ctx,
        permit,
    ) {
        Ok(res) => res,
        Err(err) => return err_output(&format!("error: {err}")),
    };
    if b_res.exit_code != 0 {
        return CommandOutput {
            exit_code: b_res.exit_code,
            stdout: b_res.output,
            stderr: String::new(),
        };
    }

    match compressor::run_fast_checks_with_ctx(paths, fast_opts, ctx) {
        Ok(res) => CommandOutput {
            exit_code: res.exit_code,
            stdout: res.output,
            stderr: String::new(),
        },
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn run_audit_cmd(
    paths: &WorkspacePaths,
    args: &AuditArgs,
    agent_env: AgentEnv,
    offline: bool,
) -> CommandOutput {
    if args.unlock_requested()
        && let Err(err) = agent_env.check_privileged_action(PrivilegedAction::UnlockConfig)
    {
        return err_output(&format!("error: {err}"));
    }

    if args.wants_rattle_review() {
        return CommandOutput::from_parts(rattle_out(
            audit::rattle_pipeline::run_rattle_review_with_base(
                paths,
                &args.to_rattle_review_options(offline),
                args.base_ref_override(),
            ),
        ));
    }

    let opts = args.to_audit_options(agent_env, offline);
    let ctx = match vcs::build_workspace_context(paths, opts.git_mode, opts.network) {
        Ok(ctx) => ctx,
        Err(err) => return err_output(&format!("error: {err}")),
    };
    match audit::run_audit_with_ctx(paths, &opts, &ctx) {
        Ok(res) => CommandOutput {
            exit_code: res.exit_code,
            stdout: res.output,
            stderr: String::new(),
        },
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn run_deny_cmd(paths: &WorkspacePaths, args: &DenyArgs, offline: bool) -> CommandOutput {
    match compressor::run_deny_check(paths, &args.to_deny_options(offline)) {
        Ok(res) => CommandOutput {
            exit_code: res.exit_code,
            stdout: res.output,
            stderr: String::new(),
        },
        Err(err) => err_output(&format!("error: {err}")),
    }
}

fn err_output(msg: &str) -> CommandOutput {
    let mut stderr = msg.to_owned();
    if !stderr.ends_with('\n') {
        stderr.push('\n');
    }
    CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr,
    }
}
