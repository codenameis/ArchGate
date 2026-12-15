use std::io::ErrorKind;

use thiserror::Error;

use crate::workspace::{self, AgentEnv, PrivilegedAction, WorkspaceError, WorkspacePaths};

#[must_use]
pub const fn zone_name() -> &'static str {
    "L2_engines"
}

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

struct TemplateSpec {
    dest_rel: &'static str,
    raw: &'static str,
}

const TEMPLATES: &[TemplateSpec] = &[
    TemplateSpec {
        dest_rel: "rust-toolchain.toml",
        raw: include_str!("../templates/rust-toolchain.toml"),
    },
    TemplateSpec {
        dest_rel: "clippy.toml",
        raw: include_str!("../templates/clippy.toml"),
    },
    TemplateSpec {
        dest_rel: "rustfmt.toml",
        raw: include_str!("../templates/rustfmt.toml"),
    },
    TemplateSpec {
        dest_rel: "deny.toml",
        raw: include_str!("../templates/deny.toml"),
    },
    TemplateSpec {
        dest_rel: ".config/nextest.toml",
        raw: include_str!("../templates/nextest.toml"),
    },
    TemplateSpec {
        dest_rel: ".cargo/mutants.toml",
        raw: include_str!("../templates/mutants.toml"),
    },
    TemplateSpec {
        dest_rel: ".cargo/config.toml",
        raw: include_str!("../templates/cargo-config.toml"),
    },
    TemplateSpec {
        dest_rel: "sgconfig.yml",
        raw: include_str!("../templates/sgconfig.yml"),
    },
    TemplateSpec {
        dest_rel: "justfile",
        raw: include_str!("../templates/justfile"),
    },
    TemplateSpec {
        dest_rel: ".ast-grep/rules/rust-ironclad.yml",
        raw: include_str!("../templates/rust-ironclad.yml"),
    },
    TemplateSpec {
        dest_rel: "AGENTS.md",
        raw: include_str!("../templates/AGENTS.md"),
    },
    TemplateSpec {
        dest_rel: ".agents/rules/rust-invariants.md",
        raw: include_str!("../templates/rust-invariants.md"),
    },
    TemplateSpec {
        dest_rel: ".agents/hooks.json",
        raw: include_str!("../templates/hooks.json"),
    },
    TemplateSpec {
        dest_rel: ".agents/agents/rust-ste-reviewer/agent.md",
        raw: include_str!("../templates/reviewer-agent.md"),
    },
    TemplateSpec {
        dest_rel: ".github/CODEOWNERS",
        raw: include_str!("../templates/CODEOWNERS"),
    },
    TemplateSpec {
        dest_rel: "tests/integration/main.rs",
        raw: include_str!("../templates/integration-main.rs"),
    },
    TemplateSpec {
        dest_rel: "boundaries.toml",
        raw: include_str!("../templates/boundaries.toml"),
    },
];

#[must_use]
pub const fn template_count() -> usize {
    TEMPLATES.len()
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
                let norm_expected = normalize_line_endings(&rendered);
                let is_match = existing_opt
                    .as_deref()
                    .is_some_and(|disk| normalize_line_endings(disk) == norm_expected);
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
}
