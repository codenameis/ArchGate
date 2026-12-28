mod analysis_args;
mod args;
mod dispatch;
mod hook_antigravity;
mod hook_cmd;
mod hook_session;
mod intel_cmd;
mod rattle_check_cmd;
mod rattle_cmd;
mod rattle_review_cmd;
mod rattle_trust_cmd;
mod report_cmd;
mod scan_cmd;

use std::ffi::OsString;
use std::io::{BufWriter, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::Parser;

use args::{Cli, Command};

pub fn run() -> ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out_buf = BufWriter::new(stdout.lock());
    let mut err_buf = BufWriter::new(stderr.lock());
    let stdin_lock = stdin.lock();
    let is_tty = stdin_lock.is_terminal();
    run_with_io_tty(
        std::env::args_os(),
        stdin_lock,
        is_tty,
        &mut out_buf,
        &mut err_buf,
    )
}

pub fn run_with_io<I, T, R, W1, W2>(args: I, stdin: R, stdout: &mut W1, stderr: &mut W2) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: Read,
    W1: Write,
    W2: Write,
{
    run_with_io_tty(args, stdin, false, stdout, stderr)
}

fn run_with_io_tty<I, T, R, W1, W2>(
    args: I,
    stdin: R,
    stdin_is_tty: bool,
    stdout: &mut W1,
    stderr: &mut W2,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: Read,
    W1: Write,
    W2: Write,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let msg = err.to_string();
            let write_res = if err.use_stderr() {
                write_all_flushed(stderr, &msg)
            } else {
                write_all_flushed(stdout, &msg)
            };
            if write_res.is_err() {
                return ExitCode::from(1);
            }
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    let (code, out_str, err_str) = match cli.command() {
        Command::Hook(hook_args) => {
            let outcome = if stdin_is_tty
                && matches!(
                    hook_args.event(),
                    args::HookCommand::Stop | args::HookCommand::SessionStart
                ) {
                hook_cmd::run_hook(
                    cli.root(),
                    cli.config(),
                    cli.offline(),
                    hook_args,
                    std::io::empty(),
                )
            } else {
                hook_cmd::run_hook(cli.root(), cli.config(), cli.offline(), hook_args, stdin)
            };
            (outcome.exit_code, outcome.stdout, outcome.stderr)
        }
        other => {
            let terminal_mode = if stdin_is_tty {
                crate::workspace::TerminalMode::InteractiveTty
            } else {
                crate::workspace::TerminalMode::NonInteractive
            };
            let out = dispatch::run_subcommand(
                &dispatch::GlobalCliOpts {
                    root: cli.root(),
                    config: cli.config().cloned(),
                    baseline: cli.baseline().cloned(),
                    offline: cli.offline(),
                    force_stateless: cli.force_stateless(),
                    terminal_mode,
                },
                other,
            );
            (
                out.exit_code(),
                out.stdout().to_owned(),
                out.stderr().to_owned(),
            )
        }
    };

    if write_all_flushed(stdout, &out_str).is_err() || write_all_flushed(stderr, &err_str).is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}

fn write_all_flushed<W: Write>(writer: &mut W, text: &str) -> std::io::Result<()> {
    if !text.is_empty() {
        writer.write_all(text.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::process::ExitCode;

    use super::run_with_io;

    #[test]
    fn cli_version_and_missing_explicit_config_behave_as_specified() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(
            ["archgate", "--version"],
            Cursor::new(Vec::<u8>::new()),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(String::from_utf8(out).unwrap().contains("archgate"));
        assert_eq!(String::from_utf8(err).unwrap(), "");

        let mut out_cfg = Vec::new();
        let mut err_cfg = Vec::new();
        let cfg_code = run_with_io(
            [
                "archgate",
                "--config",
                "nonexistent_boundaries.toml",
                "boundary",
            ],
            Cursor::new(Vec::<u8>::new()),
            &mut out_cfg,
            &mut err_cfg,
        );
        assert_eq!(cfg_code, ExitCode::from(1));
        assert_eq!(String::from_utf8(out_cfg).unwrap(), "");
        let err_str = String::from_utf8(err_cfg).unwrap();
        assert_eq!(err_str.lines().count(), 1);
        assert!(err_str.contains("nonexistent_boundaries.toml"));
    }
}
