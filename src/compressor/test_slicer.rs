#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicedTestFailure {
    pub test_name: String,
    pub location: Option<String>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlicedTestOutput {
    pub rendered: String,
    pub failure_count: usize,
    pub failures: Vec<SlicedTestFailure>,
}

#[must_use]
pub fn slice_test_output(
    raw: &str,
    max_fail_lines: usize,
    max_assert_chars: usize,
) -> SlicedTestOutput {
    let blocks = extract_failure_blocks(raw);
    if blocks.is_empty() {
        return slice_unstructured_fallback(raw, max_fail_lines);
    }

    let mut rendered_lines = Vec::new();
    let mut sliced_failures = Vec::with_capacity(blocks.len());

    for (name, body) in blocks {
        let mut location = None;
        let mut detail_lines = Vec::new();
        let mut backtrace_count = 0usize;

        for line in body {
            let trimmed = line.trim();
            if trimmed.is_empty() || is_internal_panic_frame(trimmed) {
                continue;
            }
            if location.is_none()
                && let Some(loc) = extract_panicked_location(trimmed)
            {
                location = Some(loc);
            }
            if is_stack_frame_line(trimmed) {
                if backtrace_count >= 3 {
                    continue;
                }
                backtrace_count += 1;
                detail_lines.push(format!("  {trimmed}"));
                continue;
            }
            if trimmed == "stack backtrace:"
                || trimmed.starts_with("note: run with `RUST_BACKTRACE")
            {
                continue;
            }
            detail_lines.push(truncate_assert_line(trimmed, max_assert_chars));
        }

        let header = match &location {
            Some(loc) => format!("FAIL {name} ({loc})"),
            None => format!("FAIL {name}"),
        };
        let mut failure_lines = Vec::with_capacity(max_fail_lines.max(1));
        failure_lines.push(header);
        for detail in detail_lines {
            if failure_lines.len() >= max_fail_lines.max(1) {
                break;
            }
            failure_lines.push(detail);
        }
        rendered_lines.extend(failure_lines.iter().cloned());
        sliced_failures.push(SlicedTestFailure {
            test_name: name,
            location,
            lines: failure_lines,
        });
    }

    rendered_lines.push("(raw: .archgate/last_fail.log)".to_owned());
    SlicedTestOutput {
        rendered: rendered_lines.join("\n"),
        failure_count: sliced_failures.len(),
        failures: sliced_failures,
    }
}

fn slice_unstructured_fallback(raw: &str, max_fail_lines: usize) -> SlicedTestOutput {
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty() && !is_passing_noise(l))
        .take(max_fail_lines.max(1))
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        return SlicedTestOutput::default();
    }
    lines.push("(raw: .archgate/last_fail.log)".to_owned());
    SlicedTestOutput {
        rendered: lines.join("\n"),
        failure_count: 1,
        failures: Vec::new(),
    }
}

fn extract_failure_blocks(raw: &str) -> Vec<(String, Vec<&str>)> {
    let mut blocks: Vec<(String, Vec<&str>)> = Vec::new();
    let mut current: Option<(String, Vec<&str>)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" stdout ----")
        {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some((name.trim().to_owned(), Vec::new()));
            continue;
        }
        if let Some(name) = parse_nextest_fail_header(trimmed) {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some((name.to_owned(), Vec::new()));
            continue;
        }
        if let Some((_, ref mut body)) = current {
            if trimmed == "failures:"
                || trimmed.starts_with("test result:")
                || trimmed.starts_with("Summary [")
                || trimmed.starts_with("Cancelling ")
            {
                if let Some((name, body_lines)) = current.take() {
                    blocks.push((name, body_lines));
                }
            } else if trimmed != "--- STDOUT:" && trimmed != "--- STDERR:" {
                body.push(line);
            }
        }
    }
    if let Some(last) = current {
        blocks.push(last);
    }
    blocks
}

fn parse_nextest_fail_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("FAIL [")?;
    let (_, after_bracket) = rest.split_once(']')?;
    let name = after_bracket.trim();
    (!name.is_empty()).then_some(name)
}

fn extract_panicked_location(line: &str) -> Option<String> {
    let (_, after_at) = line.split_once("panicked at ")?;
    let candidate = after_at.strip_suffix(':').unwrap_or(after_at).trim();
    if let Some((_, loc)) = candidate.rsplit_once(", ") {
        return clean_file_line_loc(loc);
    }
    clean_file_line_loc(candidate)
}

fn clean_file_line_loc(raw: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    let parts: Vec<&str> = norm.split(':').collect();
    for idx in 0..parts.len().saturating_sub(1) {
        let maybe_line = parts.get(idx + 1)?;
        if !maybe_line.is_empty() && maybe_line.bytes().all(|b| b.is_ascii_digit()) {
            let prefix = parts.get(..=idx)?;
            let file_part = prefix.join(":");
            if !file_part.trim().is_empty() {
                return Some(format!("{file_part}:{maybe_line}"));
            }
        }
    }
    None
}

fn truncate_assert_line(trimmed: &str, max_assert_chars: usize) -> String {
    for key in ["left:", "right:"] {
        if let Some(rest) = trimmed.strip_prefix(key) {
            let val = rest.trim();
            if val.chars().count() > max_assert_chars {
                let clipped: String = val.chars().take(max_assert_chars).collect();
                return format!("  {key} {clipped}...");
            }
            return format!("  {key} {val}");
        }
    }
    format!("  {trimmed}")
}

fn is_stack_frame_line(trimmed: &str) -> bool {
    let starts_numbered = trimmed
        .split_once(':')
        .is_some_and(|(num, _)| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()));
    starts_numbered || trimmed.starts_with("at ")
}

fn is_internal_panic_frame(trimmed: &str) -> bool {
    const NOISE: [&str; 12] = [
        "std::panicking::",
        "core::panicking::",
        "std::sys::backtrace",
        "std::rt::",
        "__rust_begin_short_backtrace",
        "__rust_end_short_backtrace",
        "core::ops::function::FnOnce::call_once",
        "std::thread::Builder",
        "std::panic::catch_unwind",
        "at /rustc/",
        r"at \rustc\",
        "test::run_test",
    ];
    NOISE.iter().any(|needle| trimmed.contains(needle))
}

fn is_passing_noise(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("test ") && trimmed.ends_with("... ok")
        || trimmed.starts_with("PASS [")
        || trimmed.starts_with("running ")
}
