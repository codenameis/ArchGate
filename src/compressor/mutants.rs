use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;

use super::MutantRunSummary;
use super::scope::StrictVerifyMode;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MutantException {
    pub file: String,
    pub function: String,
    pub replacement: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct MutantExceptionsDoc {
    #[serde(default)]
    exceptions: Vec<MutantException>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantStatus {
    Caught,
    Missed,
    Timeout,
    Unviable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantOutcome {
    pub file: String,
    pub function: String,
    pub replacement: String,
    pub line: usize,
    pub status: MutantStatus,
    pub package: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantEvalReport {
    pub exit_code: u8,
    pub output: String,
    pub missed: Vec<MutantOutcome>,
    pub timed_out: Vec<MutantOutcome>,
    pub silent_skip_warning: bool,
    pub evaluated_count: usize,
}

pub fn parse_mutant_exceptions(raw: &str) -> Result<Vec<MutantException>, toml::de::Error> {
    let parsed: MutantExceptionsDoc = toml::from_str(raw)?;
    Ok(parsed
        .exceptions
        .into_iter()
        .map(|mut exc| {
            exc.file = normalize_path(&exc.file);
            exc
        })
        .collect())
}

#[must_use]
pub fn is_mutant_excepted(outcome: &MutantOutcome, exceptions: &[MutantException]) -> bool {
    let outcome_file = normalize_path(&outcome.file);
    exceptions.iter().any(|exc| {
        !exc.reason.trim().is_empty()
            && normalize_path(&exc.file) == outcome_file
            && exc.function == outcome.function
            && exc.replacement == outcome.replacement
    })
}

pub fn parse_mutants_outcomes_json(raw: &str) -> Result<Vec<MutantOutcome>, serde_json::Error> {
    let root: Value = serde_json::from_str(raw)?;
    let items = if let Some(arr) = root.get("outcomes").and_then(Value::as_array) {
        arr.as_slice()
    } else if let Some(arr) = root.as_array() {
        arr.as_slice()
    } else {
        &[][..]
    };

    let mut out = Vec::new();
    for entry in items {
        if let Some(parsed) = parse_single_outcome(entry) {
            out.push(parsed);
        }
    }
    Ok(out)
}

fn parse_single_outcome(entry: &Value) -> Option<MutantOutcome> {
    let status_raw = entry
        .get("summary")
        .or_else(|| entry.get("status"))
        .and_then(Value::as_str)?;
    let status = parse_status(status_raw)?;

    if let Some(mutant) = entry.get("scenario").and_then(|s| s.get("Mutant")) {
        let file = normalize_path(mutant.get("file").and_then(Value::as_str)?);
        let function = extract_function_name(mutant.get("function")?)?;
        let replacement = mutant
            .get("replacement")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let line = mutant
            .get("span")
            .and_then(|sp| sp.get("start"))
            .and_then(|st| st.get("line"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1);
        let package = mutant
            .get("package")
            .and_then(Value::as_str)
            .map(str::to_owned);
        return Some(MutantOutcome {
            file,
            function,
            replacement,
            line,
            status,
            package,
        });
    }

    let file = entry
        .get("file")
        .and_then(Value::as_str)
        .map(normalize_path)?;
    let function = entry
        .get("function")
        .and_then(Value::as_str)
        .map(str::to_owned)?;
    let replacement = entry
        .get("replacement")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let line = entry
        .get("line")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    let package = entry
        .get("package")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(MutantOutcome {
        file,
        function,
        replacement,
        line,
        status,
        package,
    })
}

fn extract_function_name(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_owned());
    }
    val.get("function_name")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn parse_status(raw: &str) -> Option<MutantStatus> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "caughtmutant" | "caught" => Some(MutantStatus::Caught),
        "missedmutant" | "missed" => Some(MutantStatus::Missed),
        "timeout" => Some(MutantStatus::Timeout),
        "unviable" => Some(MutantStatus::Unviable),
        _ => None,
    }
}

#[must_use]
pub fn diff_intersects_prod_fn_body(diff: &str, graph: &WorkspaceGraph) -> bool {
    let touched = collect_touched_code_lines(diff);
    for (file, lines) in touched {
        let Some(analyzed) = graph.files.get(&file) else {
            continue;
        };
        if analyzed.role != FileRole::Prod {
            continue;
        }
        for span in &analyzed.summary.fn_spans {
            if span.is_test {
                continue;
            }
            if lines
                .iter()
                .any(|&ln| ln >= span.start_line && ln <= span.end_line)
            {
                return true;
            }
        }
    }
    false
}

fn collect_touched_code_lines(diff: &str) -> BTreeMap<String, BTreeSet<usize>> {
    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current_file: Option<String> = None;
    let mut old_line = 0usize;
    let mut new_line = 0usize;

    for raw_line in diff.lines() {
        if let Some(plus_path) = raw_line.strip_prefix("+++ ") {
            let trimmed = plus_path.trim().trim_matches('"');
            if trimmed == "/dev/null" {
                continue;
            }
            let norm = trimmed.strip_prefix("b/").unwrap_or(trimmed);
            current_file = Some(normalize_path(norm));
            continue;
        }
        if raw_line.starts_with("--- ") {
            if let Some(minus_path) = raw_line.strip_prefix("--- ") {
                let trimmed = minus_path.trim().trim_matches('"');
                if trimmed != "/dev/null" {
                    let norm = trimmed.strip_prefix("a/").unwrap_or(trimmed);
                    current_file = Some(normalize_path(norm));
                }
            }
            continue;
        }
        if let Some((o_start, n_start)) = parse_hunk_starts(raw_line) {
            old_line = o_start;
            new_line = n_start;
            continue;
        }
        let Some(ref rel) = current_file else {
            continue;
        };
        if let Some(added) = raw_line.strip_prefix('+') {
            if is_executable_code_line(added) {
                map.entry(rel.clone()).or_default().insert(new_line);
            }
            new_line += 1;
        } else if let Some(removed) = raw_line.strip_prefix('-') {
            if is_executable_code_line(removed) {
                map.entry(rel.clone()).or_default().insert(old_line);
            }
            old_line += 1;
        } else if raw_line.starts_with(' ') {
            old_line += 1;
            new_line += 1;
        }
    }
    map
}

fn parse_hunk_starts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, after_space) = rest.split_once(" +")?;
    let (new_part, _) = after_space.split_once(" @@")?;
    let old_start = old_part
        .split_once(',')
        .map_or(old_part, |(s, _)| s)
        .parse::<usize>()
        .ok()?;
    let new_start = new_part
        .split_once(',')
        .map_or(new_part, |(s, _)| s)
        .parse::<usize>()
        .ok()?;
    Some((old_start, new_start))
}

fn is_executable_code_line(line_body: &str) -> bool {
    let trimmed = line_body.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("*/")
        || trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
    {
        return false;
    }
    if let Some(after_star) = trimmed.strip_prefix('*')
        && (after_star.is_empty() || after_star.starts_with(' ') || after_star.starts_with('/'))
    {
        return false;
    }
    true
}

#[must_use]
pub fn evaluate_mutant_outcomes(
    outcomes: &[MutantOutcome],
    exceptions: &[MutantException],
    diff: &str,
    graph: &WorkspaceGraph,
    strict_verify: StrictVerifyMode,
) -> MutantEvalReport {
    let mut missed = Vec::new();
    let mut timed_out = Vec::new();
    let mut evaluated_count = 0usize;

    for item in outcomes {
        match item.status {
            MutantStatus::Caught => {
                evaluated_count += 1;
            }
            MutantStatus::Missed => {
                evaluated_count += 1;
                if !is_mutant_excepted(item, exceptions) {
                    missed.push(item.clone());
                }
            }
            MutantStatus::Timeout => {
                evaluated_count += 1;
                timed_out.push(item.clone());
            }
            MutantStatus::Unviable => {}
        }
    }

    if !missed.is_empty() {
        return MutantEvalReport {
            exit_code: 2,
            output: format_mutant_failure_lines("MUT-001", "survived", "MISSED", &missed),
            missed,
            timed_out,
            silent_skip_warning: false,
            evaluated_count,
        };
    }

    if !timed_out.is_empty() {
        return MutantEvalReport {
            exit_code: 2,
            output: format_mutant_failure_lines(
                "MUT-002",
                "timed out even after -j 1 retry",
                "TIMEOUT",
                &timed_out,
            ),
            missed,
            timed_out,
            silent_skip_warning: false,
            evaluated_count,
        };
    }

    if evaluated_count == 0 && diff_intersects_prod_fn_body(diff, graph) {
        let exit_code = match strict_verify {
            StrictVerifyMode::Strict => 2,
            StrictVerifyMode::Lenient => 0,
        };
        return MutantEvalReport {
            exit_code,
            output: "[MUT-003] diff touches production function body but 0 valid mutants were evaluated\n".to_owned(),
            missed,
            timed_out,
            silent_skip_warning: true,
            evaluated_count,
        };
    }

    MutantEvalReport {
        exit_code: 0,
        output: "OK\n".to_owned(),
        missed,
        timed_out,
        silent_skip_warning: false,
        evaluated_count,
    }
}

fn format_mutant_failure_lines(
    rule: &str,
    summary: &str,
    label: &str,
    items: &[MutantOutcome],
) -> String {
    let mut lines = Vec::with_capacity(items.len() + 1);
    lines.push(format!("[{rule}] {} mutant(s) {summary}:", items.len()));
    for item in items {
        lines.push(format!(
            "  {label} {}:{}: {} -> {}",
            item.file, item.line, item.function, item.replacement
        ));
    }
    lines.join("\n")
}

#[must_use]
pub(super) fn summarize_mutant_outcomes(
    outcomes: &[MutantOutcome],
    exceptions: &[MutantException],
    output: String,
) -> MutantRunSummary {
    let total = outcomes.len();
    let caught = outcomes
        .iter()
        .filter(|o| o.status == MutantStatus::Caught)
        .count();
    let excepted = outcomes
        .iter()
        .filter(|o| {
            matches!(o.status, MutantStatus::Missed | MutantStatus::Timeout)
                && is_mutant_excepted(o, exceptions)
        })
        .count();
    let survived = outcomes
        .iter()
        .filter(|o| {
            matches!(o.status, MutantStatus::Missed | MutantStatus::Timeout)
                && !is_mutant_excepted(o, exceptions)
        })
        .count();
    MutantRunSummary {
        tool_missing: false,
        total,
        caught,
        excepted,
        survived,
        output,
    }
}

fn normalize_path(raw: &str) -> String {
    crate::workspace::normalize_rel_path(raw)
}
