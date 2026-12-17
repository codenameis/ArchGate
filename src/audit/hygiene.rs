use std::collections::{BTreeMap, BTreeSet};

use syn::{Item, Visibility};

use crate::cohesion::VisibilityLeakFinding;
use crate::git_history::{self, GitHistoryError};
use crate::graph::WorkspaceGraph;
use crate::policy::{FileRole, PolicyMode};
use crate::vcs::{GitMode, VcsBackend};
use crate::workspace::{self, WorkspacePaths};

const FILE_BLOAT_ADVISORY_PROD_LINES: usize = 450;
const FILE_BLOAT_OVER_CAP_PROD_LINES: usize = 600;
const FILE_BLOAT_OVER_CAP_TOTAL_LINES: usize = 800;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HygieneFinding {
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prod_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub message: String,
}

pub(super) struct HygieneInput<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) vcs: &'a VcsBackend,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) visibility_leaks: &'a [VisibilityLeakFinding],
    pub(super) restricted_mods: &'a BTreeMap<String, String>,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
    pub(super) now_unix_secs: i64,
    pub(super) git_mode: GitMode,
    pub(super) policy_mode: PolicyMode,
}

pub(super) fn analyze_hygiene(
    input: &HygieneInput<'_>,
) -> Result<Vec<HygieneFinding>, GitHistoryError> {
    let mut findings = Vec::new();

    collect_file_bloat(input, &mut findings);
    collect_shattering_and_allow_debt(input, &mut findings)?;
    collect_single_consumer_shared(input, &mut findings);

    for leak in input.visibility_leaks {
        findings.push(HygieneFinding {
            kind: "visibility_leak".to_owned(),
            file: leak.file.clone(),
            line: leak.line,
            symbol: leak.symbol.clone(),
            test_only: Some(leak.test_only),
            age_days: None,
            prod_lines: None,
            total_lines: None,
            tier: None,
            message: format!(
                "{} symbol `{}` has zero external production consumers",
                leak.scope, leak.symbol
            ),
        });
    }

    findings.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    Ok(findings)
}

fn collect_file_bloat(input: &HygieneInput<'_>, findings: &mut Vec<HygieneFinding>) {
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod
            || input.scope_files.is_some_and(|s| !s.contains(rel_path))
        {
            continue;
        }
        let prod = analyzed.summary.prod_lines;
        let total = analyzed.summary.total_lines;
        let tier =
            if prod > FILE_BLOAT_OVER_CAP_PROD_LINES || total > FILE_BLOAT_OVER_CAP_TOTAL_LINES {
                Some("over_cap")
            } else if prod > FILE_BLOAT_ADVISORY_PROD_LINES {
                Some("advisory")
            } else {
                None
            };
        if let Some(tier_label) = tier {
            findings.push(HygieneFinding {
                kind: "file_bloat".to_owned(),
                file: rel_path.clone(),
                line: 1,
                symbol: rel_path.clone(),
                test_only: None,
                age_days: None,
                prod_lines: Some(prod),
                total_lines: Some(total),
                tier: Some(tier_label.to_owned()),
                message: format!("prod_lines={prod}, total_lines={total} (tier={tier_label})"),
            });
        }
    }
}

fn collect_shattering_and_allow_debt(
    input: &HygieneInput<'_>,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), GitHistoryError> {
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if let Some(scope) = input.scope_files
            && !scope.contains(rel_path)
        {
            continue;
        }

        for m in &analyzed.summary.helper_shattering {
            findings.push(HygieneFinding {
                kind: "helper_shattering".to_owned(),
                file: rel_path.clone(),
                line: 1,
                symbol: m.fn_name.clone(),
                test_only: None,
                age_days: None,
                prod_lines: None,
                total_lines: None,
                tier: None,
                message: format!(
                    "single-use helper `{}` ({} lines, {} params) in `{}`",
                    m.fn_name, m.body_lines, m.param_count, m.parent_fn
                ),
            });
        }

        let mut file_blame_ages: Option<Option<BTreeMap<usize, u64>>> = None;
        for v in &analyzed.summary.rule_violations {
            if (v.rule_id != "IRONCLAD-001" && v.rule_id != "IRONCLAD-003")
                || analyzed
                    .summary
                    .is_standalone_allowed_unsafe_expect(input.policy_mode, v)
            {
                continue;
            }
            let ages = if let Some(cached) = &file_blame_ages {
                cached.as_ref()
            } else {
                let loaded = git_history::blame_file_line_ages(
                    input.paths,
                    input.vcs,
                    rel_path,
                    input.now_unix_secs,
                    input.git_mode,
                )?;
                file_blame_ages.insert(loaded).as_ref()
            };
            let age_days = ages.and_then(|map| map.get(&v.line).copied());

            let symbol = if v.subkind.is_empty() {
                v.rule_id.clone()
            } else {
                format!("{}:{}", v.rule_id, v.subkind)
            };

            findings.push(HygieneFinding {
                kind: "allow_debt".to_owned(),
                file: rel_path.clone(),
                line: v.line,
                symbol,
                test_only: None,
                age_days,
                prod_lines: None,
                total_lines: None,
                tier: None,
                message: v.message.clone(),
            });
        }
    }
    Ok(())
}

fn collect_single_consumer_shared(input: &HygieneInput<'_>, findings: &mut Vec<HygieneFinding>) {
    if input.restricted_mods.is_empty() {
        return;
    }

    let mut prod_importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        for edge in &analyzed.summary.use_edges {
            if edge.in_test_context || edge.root_segment != "crate" {
                continue;
            }
            if let Some(target_mod) = edge.segments.get(1)
                && let Some(target_file) = input.restricted_mods.get(target_mod)
                && target_file != rel_path
                && !workspace::is_same_component_pair(rel_path, target_file)
            {
                prod_importers
                    .entry(target_file.clone())
                    .or_default()
                    .insert(rel_path.clone());
            }
        }
    }

    for (target_file, consumers) in prod_importers {
        if let Some(scope) = input.scope_files
            && !scope.contains(&target_file)
        {
            continue;
        }
        if consumers.len() == 1
            && let Some(sole) = consumers.into_iter().next()
        {
            findings.push(HygieneFinding {
                kind: "single_consumer_shared".to_owned(),
                file: target_file.clone(),
                line: 1,
                symbol: target_file,
                test_only: None,
                age_days: None,
                prod_lines: None,
                total_lines: None,
                tier: None,
                message: format!(
                    "crate-private shared module has only one external consumer `{sole}`"
                ),
            });
        }
    }
}

pub(super) fn collect_lib_restricted_mods(
    rel_path: &str,
    ast: &syn::File,
    graph: &WorkspaceGraph,
    mods: &mut BTreeMap<String, String>,
) {
    if rel_path != "src/lib.rs" && !rel_path.ends_with("/lib.rs") {
        return;
    }
    let prefix = rel_path.strip_suffix("lib.rs").unwrap_or("");
    for item in &ast.items {
        if let Item::Mod(m) = item
            && m.content.is_none()
            && matches!(m.vis, Visibility::Restricted(_))
        {
            let name = m.ident.to_string();
            let target_rel = format!("{prefix}{name}.rs");
            if graph.files.contains_key(&target_rel) {
                mods.insert(name, target_rel);
            }
        }
    }
}
