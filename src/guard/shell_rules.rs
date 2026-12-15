use super::shell_lex::{ShellViolation, block, is_protected_or_cargo_target};

pub(super) fn scan_git(args: &[String]) -> Result<(), ShellViolation> {
    let i = skip_git_global_flags(args)?;
    let Some(subcmd) = args.get(i).map(String::as_str) else {
        return Ok(());
    };
    let rest = args.get(i + 1..).unwrap_or(&[]);

    if matches!(
        subcmd,
        "commit"
            | "commit-tree"
            | "update-ref"
            | "reset"
            | "rebase"
            | "merge"
            | "cherry-pick"
            | "am"
            | "stash"
            | "clean"
            | "apply"
    ) {
        return Err(block(
            "CMD-GIT-MUTATE",
            format!("git {subcmd}"),
            "agent Git history or HEAD mutation is forbidden",
            format!("git {subcmd}"),
            "leave commits/history to the human operator; use read-only git status/diff/log",
        ));
    }

    if subcmd == "switch"
        && rest
            .iter()
            .any(|a| matches!(a.as_str(), "-f" | "--force" | "-C" | "--force-create"))
    {
        return Err(block(
            "CMD-GIT-MUTATE",
            "git switch",
            "forced branch switch is forbidden",
            "git switch -f/-C",
            "do not rewrite or force-switch branches",
        ));
    }

    if subcmd == "checkout" {
        if rest
            .iter()
            .any(|a| matches!(a.as_str(), "-f" | "--force" | "-B"))
        {
            return Err(block(
                "CMD-GIT-MUTATE",
                "git checkout",
                "forced git checkout is forbidden",
                "git checkout -f/-B",
                "do not force-overwrite workspace state",
            ));
        }
        if let Some(sep_pos) = rest.iter().position(|a| a == "--") {
            check_protected_args(rest.get(sep_pos + 1..).unwrap_or(&[]), "git checkout --")?;
        }
    }

    if subcmd == "restore" {
        check_protected_args(rest, "git restore")?;
    }
    if subcmd == "push"
        && rest.iter().any(|a| {
            matches!(
                a.as_str(),
                "-f" | "--force" | "--force-with-lease" | "--force-if-includes"
            ) || a.starts_with("--force-with-lease=")
                || (a.starts_with('+') && a.len() > 1)
        })
    {
        return Err(block(
            "CMD-GIT-MUTATE",
            "git push",
            "forced git push is forbidden",
            "git push --force / +refspec",
            "do not force-push or rewrite remote history",
        ));
    }
    Ok(())
}

fn skip_git_global_flags(args: &[String]) -> Result<usize, ShellViolation> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if let Some(cfg_val) = arg.strip_prefix("-c=") {
            check_git_cfg_override(cfg_val)?;
            i += 1;
            continue;
        }
        if arg == "-c" {
            if let Some(cfg_val) = args.get(i + 1) {
                check_git_cfg_override(cfg_val)?;
            }
            i += 2;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-C" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    Ok(i)
}

fn check_git_cfg_override(kv: &str) -> Result<(), ShellViolation> {
    if kv.to_ascii_lowercase().starts_with("core.hookspath") {
        return Err(block(
            "SCOPE-003",
            "core.hooksPath",
            "overriding Git core.hooksPath is forbidden",
            kv.to_owned(),
            "do not bypass Git hooks via -c core.hooksPath",
        ));
    }
    Ok(())
}

pub(super) fn scan_cargo(args: &[String]) -> Result<(), ShellViolation> {
    let (cargo_side, passthrough) = match args.iter().position(|a| a == "--") {
        Some(sep) => (
            args.get(..sep).unwrap_or(&[]),
            args.get(sep + 1..).unwrap_or(&[]),
        ),
        None => (args, &[][..]),
    };

    for arg in cargo_side {
        if arg == "--config" || arg.starts_with("--config=") {
            return Err(block(
                "SCOPE-003",
                "cargo --config",
                "overriding Cargo config via CLI is forbidden",
                arg.clone(),
                "use project Cargo.toml / .cargo/config.toml directly",
            ));
        }
    }

    let Some((sub_raw, sub_idx)) = find_cargo_subcommand(cargo_side) else {
        return Ok(());
    };
    let sub = match sub_raw {
        "t" => "test",
        "b" => "bench",
        other => other,
    };
    let sub_cargo_args = cargo_side.get(sub_idx + 1..).unwrap_or(&[]);

    if matches!(sub, "test" | "bench" | "nextest") {
        for arg in sub_cargo_args.iter().chain(passthrough.iter()) {
            if arg == "--skip"
                || arg.starts_with("--skip=")
                || arg == "--exclude"
                || arg.starts_with("--exclude=")
            {
                return Err(block(
                    "SCOPE-002",
                    format!("cargo {sub}"),
                    "skipping or excluding tests via CLI flags is forbidden",
                    arg.clone(),
                    "run full test targets without --skip or --exclude",
                ));
            }
        }
    }

    if matches!(sub, "rustc" | "clippy") {
        for arg in passthrough {
            if arg == "-A"
                || arg.starts_with("-A")
                || arg == "--allow"
                || arg.starts_with("--allow=")
                || arg == "--cap-lints"
                || arg.starts_with("--cap-lints=")
            {
                return Err(block(
                    "SCOPE-003",
                    format!("cargo {sub}"),
                    "suppressing compiler/clippy lints via CLI flags is forbidden",
                    arg.clone(),
                    "resolve compiler diagnostics structurally",
                ));
            }
        }
    }
    Ok(())
}

fn find_cargo_subcommand(cargo_side: &[String]) -> Option<(&str, usize)> {
    let mut i = 0;
    while let Some(arg) = cargo_side.get(i) {
        if arg.starts_with('+') {
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--manifest-path"
                | "--target-dir"
                | "--color"
                | "-j"
                | "--jobs"
                | "-C"
                | "--message-format"
                | "--target"
                | "-p"
                | "--package"
                | "-Z"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some((arg.as_str(), i));
    }
    None
}

pub(super) fn scan_archgate(args: &[String]) -> Result<(), ShellViolation> {
    let has_init = args.iter().any(|a| a == "init");
    let has_force = args.iter().any(|a| a == "--force");
    for arg in args {
        if matches!(
            arg.as_str(),
            "--unlock-config" | "--snapshot-update" | "--write-baseline"
        ) {
            return Err(block(
                "SCOPE-003",
                arg.clone(),
                "privileged archgate override flag is forbidden in agent shell",
                arg.clone(),
                "run archgate without privileged unlock/baseline override flags",
            ));
        }
    }
    if has_init && has_force {
        return Err(block(
            "SCOPE-003",
            "archgate init --force",
            "archgate init --force is forbidden in agent shell",
            "--force".to_owned(),
            "run `archgate init --check` or without `--force`",
        ));
    }
    Ok(())
}

pub(super) fn check_script_targets(script: &str, cmd_base: &str) -> Result<(), ShellViolation> {
    let normalized = script.replace(
        ['\'', '"', '`', '(', ')', '[', ']', '{', '}', ',', ';', '='],
        " ",
    );
    for token in normalized.split_whitespace() {
        if let Some(norm) = is_protected_or_cargo_target(token) {
            return Err(block(
                "SCOPE-003",
                &norm,
                "inline script targeting protected file or Cargo.toml is forbidden",
                format!("{cmd_base} inline script referenced {norm}"),
                "do not modify protected config files or Cargo.toml via scripts",
            ));
        }
    }
    Ok(())
}

pub(super) fn scan_pivot_tools(cmd_base: &str, args: &[String]) -> Result<(), ShellViolation> {
    match cmd_base {
        "sed" => {
            let inplace = args
                .iter()
                .any(|a| a == "-i" || a == "--in-place" || a.starts_with("-i"));
            if inplace {
                check_protected_args(args, "sed -i")?;
            }
        }
        "awk" | "gawk" => {
            let inplace = args
                .iter()
                .any(|a| a == "-i" || a.starts_with("-i") || a == "--include");
            if inplace {
                check_protected_args(args, cmd_base)?;
            }
        }
        "tee" | "rm" | "mv" | "cp" | "ln" | "unlink" | "truncate" | "install" | "del" | "erase"
        | "rd" | "rmdir" | "copy" | "xcopy" | "robocopy" | "move" | "ren" | "rename"
        | "remove-item" | "ri" | "copy-item" | "cpi" | "move-item" | "mi" | "rename-item"
        | "rni" | "set-content" | "sc" | "add-content" | "ac" | "clear-content" | "clc"
        | "out-file" | "new-item" | "ni" => {
            check_protected_args(args, cmd_base)?;
        }
        "dd" => {
            for arg in args {
                if let Some(target) = arg.strip_prefix("of=")
                    && let Some(norm) = is_protected_or_cargo_target(target)
                {
                    return Err(block(
                        "SCOPE-003",
                        &norm,
                        "dd output target is a protected file or Cargo.toml",
                        arg.clone(),
                        "do not overwrite protected files with dd",
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn check_protected_args(args: &[String], tool: &str) -> Result<(), ShellViolation> {
    for arg in args {
        let candidate = if arg.starts_with('-') {
            arg.split_once('=')
                .or_else(|| arg.split_once(':'))
                .map(|(_, val)| val)
        } else {
            Some(arg.as_str())
        };
        if let Some(target) = candidate
            && let Some(norm) = is_protected_or_cargo_target(target)
        {
            return Err(block(
                "SCOPE-003",
                &norm,
                format!("command `{tool}` targeting protected file or Cargo.toml is forbidden"),
                norm.clone(),
                "edit only authorized source files through pre-edit checks",
            ));
        }
    }
    Ok(())
}
