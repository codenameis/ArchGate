use std::collections::{BTreeMap, BTreeSet};

use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;

pub(super) fn extract_killing_tests_from_log(log_text: &str) -> BTreeSet<String> {
    let mut killers = BTreeSet::new();
    let mut cur_prefix: Option<String> = None;
    for raw_line in log_text.lines() {
        let line = raw_line.trim();
        if let Some(prefix) = parse_cargo_test_target_prefix(line) {
            cur_prefix = Some(prefix);
            continue;
        }
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(name_part) = rest.strip_suffix(" ... FAILED")
        {
            let name = name_part.trim();
            if !name.is_empty() {
                let qualified = match &cur_prefix {
                    Some(p) => format!("{p}{name}"),
                    None => format!("unknown::{name}"),
                };
                killers.insert(qualified);
            }
            continue;
        }
        if (line.starts_with("FAIL [") || line.starts_with("FAIL "))
            && let Some(after_bracket) = line.split_once(']').map(|(_, r)| r.trim())
        {
            let parts: Vec<&str> = after_bracket.split_whitespace().collect();
            let (target_opt, raw_name) = match parts.as_slice() {
                [.., bin_id, name] => (Some(*bin_id), *name),
                [name] => (None, *name),
                [] => continue,
            };
            let clean = raw_name.trim_matches(|c: char| c == '`' || c == '"' || c == '\'');
            if !clean.is_empty() {
                let qualified = match target_opt {
                    Some(bin_id) => format!("{}{clean}", nextest_bin_prefix(bin_id)),
                    None => format!("unknown::{clean}"),
                };
                killers.insert(qualified);
            }
        }
    }
    killers
}

fn parse_cargo_test_target_prefix(line: &str) -> Option<String> {
    if let Some(rest) = line.strip_prefix("Running unittests ") {
        let first = rest.split_whitespace().next()?.replace('\\', "/");
        if first == "src/main.rs" || first.ends_with("/src/main.rs") {
            return Some("main::".to_owned());
        }
        if let Some(bin_tail) = first
            .split_once("/src/bin/")
            .map(|(_, t)| t)
            .or_else(|| first.strip_prefix("src/bin/"))
            && let Some(stem) = bin_tail
                .strip_suffix(".rs")
                .and_then(|s| s.split('/').next())
                .filter(|s| !s.is_empty())
        {
            return Some(format!("bin::{stem}::"));
        }
        return Some("lib::".to_owned());
    }
    let rest = line.strip_prefix("Running ")?;
    let norm = rest.split_whitespace().next()?.replace('\\', "/");
    let tests_tail = norm
        .split_once("/tests/")
        .map(|(_, t)| t)
        .or_else(|| norm.strip_prefix("tests/"))?;
    let target = tests_tail
        .strip_suffix(".rs")?
        .split('/')
        .next()
        .filter(|s| !s.is_empty())?;
    Some(format!("test::{target}::"))
}

fn nextest_bin_prefix(bin_id: &str) -> String {
    if let Some((_, sub)) = bin_id.split_once("::") {
        if let Some(bin_name) = sub.strip_prefix("bin/") {
            format!("bin::{bin_name}::")
        } else {
            format!("test::{sub}::")
        }
    } else {
        "lib::".to_owned()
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
            current_file = Some(crate::workspace::normalize_rel_path(norm));
            continue;
        }
        if let Some(minus_path) = raw_line.strip_prefix("--- ") {
            let trimmed = minus_path.trim().trim_matches('"');
            if trimmed != "/dev/null" {
                let norm = trimmed.strip_prefix("a/").unwrap_or(trimmed);
                current_file = Some(crate::workspace::normalize_rel_path(norm));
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

#[cfg(test)]
mod tests {
    #[test]
    fn parses_cargo_test_and_nextest_failure_lines() {
        use super::extract_killing_tests_from_log;
        use std::collections::BTreeSet;

        let log = concat!(
            "Running unittests src/lib.rs (target/debug/deps/app-123)\n",
            "running 3 tests\n",
            "test math::adds_correctly ... ok\n",
            "test math::handles_zero ... FAILED\n",
            "Running unittests src/main.rs (target/debug/deps/app-bin)\n",
            "test cli_ok ... FAILED\n",
            "Running unittests src/bin/worker.rs (target/debug/deps/worker-1)\n",
            "test runs ... FAILED\n",
            "Running tests/suite.rs (target/debug/deps/suite-456)\n",
            "test rejects_empty ... FAILED\n",
            "Running tests/integration/main.rs (target/debug/deps/integration-789)\n",
            "test sub::checks ... FAILED\n",
            "        FAIL [   0.012s] app::integration suite::rejects_negative\n",
            "        FAIL [   0.012s] app::bin/worker worker_ok\n",
        );
        let killers = extract_killing_tests_from_log(log);
        assert_eq!(
            killers,
            BTreeSet::from([
                "lib::math::handles_zero".to_owned(),
                "main::cli_ok".to_owned(),
                "bin::worker::runs".to_owned(),
                "test::suite::rejects_empty".to_owned(),
                "test::integration::sub::checks".to_owned(),
                "test::integration::suite::rejects_negative".to_owned(),
                "bin::worker::worker_ok".to_owned(),
            ])
        );
    }
}
