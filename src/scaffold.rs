use std::io::ErrorKind;

use thiserror::Error;

use crate::workspace::{self, AgentEnv, PrivilegedAction, WorkspaceError, WorkspacePaths};

#[derive(Debug, Error)]
pub enum ScaffoldError {
    #[error("scaffold I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScaffoldMode {
    Write,
    DryRun,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwritePolicy {
    PreserveExisting,
    Force,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldOptions {
    pub mode: ScaffoldMode,
    pub overwrite: OverwritePolicy,
    pub toolchain: String,
    pub agent_env: AgentEnv,
}

impl Default for ScaffoldOptions {
    fn default() -> Self {
        Self {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "stable".to_owned(),
            agent_env: AgentEnv::from_process_env(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScaffoldResult {
    pub exit_code: u8,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<String>,
    pub drifted: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckStrategy {
    ExactContent,
    ExistsNonEmpty,
}

struct TemplateSpec {
    dest_rel: &'static str,
    raw: &'static str,
    check: CheckStrategy,
}

const TEMPLATES: &[TemplateSpec] = &[
    TemplateSpec {
        dest_rel: "rust-toolchain.toml",
        raw: include_str!("../templates/rust-toolchain.toml"),
        check: CheckStrategy::ExistsNonEmpty,
    },
    TemplateSpec {
        dest_rel: "clippy.toml",
        raw: include_str!("../templates/clippy.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: "rustfmt.toml",
        raw: include_str!("../templates/rustfmt.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: "deny.toml",
        raw: include_str!("../templates/deny.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".config/nextest.toml",
        raw: include_str!("../templates/nextest.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".cargo/mutants.toml",
        raw: include_str!("../templates/mutants.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".cargo/config.toml",
        raw: include_str!("../templates/cargo-config.toml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: "sgconfig.yml",
        raw: include_str!("../templates/sgconfig.yml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: "justfile",
        raw: include_str!("../templates/justfile"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".ast-grep/rules/rust-ironclad.yml",
        raw: include_str!("../templates/rust-ironclad.yml"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: "AGENTS.md",
        raw: include_str!("../templates/AGENTS.md"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".agents/rules/rust-invariants.md",
        raw: include_str!("../templates/rust-invariants.md"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".agents/hooks.json",
        raw: include_str!("../templates/hooks.json"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".agents/agents/rust-ste-reviewer/agent.md",
        raw: include_str!("../templates/reviewer-agent.md"),
        check: CheckStrategy::ExactContent,
    },
    TemplateSpec {
        dest_rel: ".github/CODEOWNERS",
        raw: include_str!("../templates/CODEOWNERS"),
        check: CheckStrategy::ExistsNonEmpty,
    },
    TemplateSpec {
        dest_rel: "tests/integration/main.rs",
        raw: include_str!("../templates/integration-main.rs"),
        check: CheckStrategy::ExistsNonEmpty,
    },
    TemplateSpec {
        dest_rel: "boundaries.toml",
        raw: include_str!("../templates/boundaries.toml"),
        check: CheckStrategy::ExistsNonEmpty,
    },
];

#[must_use]
pub const fn template_count() -> usize {
    TEMPLATES.len()
}

#[must_use]
pub fn managed_template_paths() -> Vec<&'static str> {
    TEMPLATES.iter().map(|spec| spec.dest_rel).collect()
}

pub fn run_init(
    paths: &WorkspacePaths,
    opts: &ScaffoldOptions,
) -> Result<ScaffoldResult, ScaffoldError> {
    if opts.overwrite == OverwritePolicy::Force {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::InitForce)?;
    }

    let mut result = ScaffoldResult::default();
    for spec in TEMPLATES {
        let rendered = render_template(spec.raw, &opts.toolchain);
        let dest_abs = paths.root.join(spec.dest_rel);
        let existing_opt = match std::fs::read_to_string(&dest_abs) {
            Ok(text) => Some(text),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(ScaffoldError::Io(err)),
        };

        match opts.mode {
            ScaffoldMode::Check => {
                let is_match = match spec.check {
                    CheckStrategy::ExactContent => {
                        let norm_expected = normalize_line_endings(&rendered);
                        existing_opt
                            .as_deref()
                            .is_some_and(|disk| normalize_line_endings(disk) == norm_expected)
                    }
                    CheckStrategy::ExistsNonEmpty => existing_opt
                        .as_deref()
                        .is_some_and(|disk| !disk.trim().is_empty()),
                };
                if !is_match {
                    result.drifted.push(spec.dest_rel.to_owned());
                }
            }
            ScaffoldMode::DryRun => match existing_opt {
                None => result.created.push(spec.dest_rel.to_owned()),
                Some(disk)
                    if opts.overwrite == OverwritePolicy::Force
                        && normalize_line_endings(&disk) != normalize_line_endings(&rendered) =>
                {
                    result.updated.push(spec.dest_rel.to_owned());
                }
                Some(_) => result.skipped.push(spec.dest_rel.to_owned()),
            },
            ScaffoldMode::Write => match existing_opt {
                None => {
                    workspace::write_bytes_atomic(&dest_abs, rendered.as_bytes())?;
                    result.created.push(spec.dest_rel.to_owned());
                }
                Some(disk)
                    if opts.overwrite == OverwritePolicy::Force
                        && normalize_line_endings(&disk) != normalize_line_endings(&rendered) =>
                {
                    workspace::write_bytes_atomic(&dest_abs, rendered.as_bytes())?;
                    result.updated.push(spec.dest_rel.to_owned());
                }
                Some(_) => result.skipped.push(spec.dest_rel.to_owned()),
            },
        }
    }

    if opts.mode == ScaffoldMode::Check && !result.drifted.is_empty() {
        result.exit_code = 1;
    }
    Ok(result)
}

fn render_template(raw: &str, toolchain: &str) -> String {
    raw.replace("{{TOOLCHAIN}}", toolchain)
}

fn normalize_line_endings(text: &str) -> String {
    text.replace("\r\n", "\n")
}

#[cfg(test)]
mod tests {
    use super::{normalize_line_endings, render_template, template_count};

    #[test]
    fn scaffold_embeds_seventeen_templates_and_renders_toolchain() {
        assert_eq!(template_count(), 17);
        assert_eq!(
            render_template("channel = \"{{TOOLCHAIN}}\"", "1.100.1"),
            "channel = \"1.100.1\""
        );
        assert_eq!(normalize_line_endings("a\r\nb\r\n"), "a\nb\n");
    }

    #[test]
    fn check_mode_allows_customized_starter_files_when_non_empty() {
        use super::{OverwritePolicy, ScaffoldMode, ScaffoldOptions, run_init};
        use crate::workspace::{AgentEnv, WorkspacePaths};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let write_opts = ScaffoldOptions {
            mode: ScaffoldMode::Write,
            overwrite: OverwritePolicy::PreserveExisting,
            toolchain: "1.100.1".to_owned(),
            agent_env: AgentEnv::new(false),
        };
        let _w = run_init(&paths, &write_opts).unwrap();

        std::fs::write(tmp.path().join("boundaries.toml"), "# custom zones\n").unwrap();
        std::fs::write(tmp.path().join(".github/CODEOWNERS"), "* @team\n").unwrap();
        let check_opts = ScaffoldOptions {
            mode: ScaffoldMode::Check,
            ..write_opts
        };
        let ok = run_init(&paths, &check_opts).unwrap();
        assert_eq!(ok.exit_code, 0, "unexpected drift: {:?}", ok.drifted);

        std::fs::write(tmp.path().join("boundaries.toml"), "   \n").unwrap();
        let empty_fail = run_init(&paths, &check_opts).unwrap();
        assert_eq!(empty_fail.exit_code, 1);
        assert_eq!(empty_fail.drifted, vec!["boundaries.toml"]);
    }
}
