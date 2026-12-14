use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompressedDiagnostics {
    pub rendered: String,
    pub total_entries: usize,
    pub shown_entries: usize,
    pub suppressed_warnings: usize,
    pub has_errors: bool,
    pub has_e0277: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CausalTier {
    SyntaxImport = 0,
    TypeBorrow = 1,
    WarningClippy = 2,
}

#[derive(Debug, Clone)]
struct SpanDetail {
    line_start: usize,
    label: String,
}

#[derive(Debug, Clone)]
struct ParsedMessage {
    tier: CausalTier,
    level: String,
    code: Option<String>,
    text: String,
    file: String,
    line: usize,
    col: usize,
    secondaries: Vec<SpanDetail>,
    suggestions: Vec<String>,
}

#[derive(Debug, Clone)]
struct DiagnosticCluster {
    tier: CausalTier,
    level: String,
    code: Option<String>,
    text: String,
    file: String,
    line: usize,
    col: usize,
    count: usize,
    secondaries: Vec<SpanDetail>,
    suggestions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    level: String,
    code: Option<String>,
    text: String,
    file: String,
    line: usize,
    col: usize,
}

#[must_use]
pub fn compress_cargo_json(raw_json_lines: &str, max_issues: usize) -> CompressedDiagnostics {
    let parsed = parse_compiler_messages(raw_json_lines);
    let has_hard_error = parsed
        .iter()
        .any(|m| matches!(m.tier, CausalTier::SyntaxImport | CausalTier::TypeBorrow));

    let mut suppressed_warnings = 0;
    let mut kept = Vec::new();
    for msg in parsed {
        if has_hard_error && msg.tier == CausalTier::WarningClippy {
            suppressed_warnings += 1;
        } else {
            kept.push(msg);
        }
    }

    let clusters = build_clusters(kept);
    let has_e0277 = clusters.iter().any(|c| c.code.as_deref() == Some("E0277"));
    let total_entries = clusters.len();
    let shown_count = max_issues.min(total_entries);
    let shown = clusters.get(..shown_count).unwrap_or(&[]);

    let rendered = render_clusters(shown, total_entries, has_e0277, suppressed_warnings);
    CompressedDiagnostics {
        rendered,
        total_entries,
        shown_entries: shown.len(),
        suppressed_warnings,
        has_errors: has_hard_error || total_entries > 0,
        has_e0277,
    }
}

fn parse_compiler_messages(raw_json_lines: &str) -> Vec<ParsedMessage> {
    let mut seen = BTreeSet::new();
    let mut results = Vec::new();

    for raw_line in raw_json_lines.lines() {
        let trimmed = raw_line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg_obj) = val.get("message") else {
            continue;
        };
        let Some(parsed) = parse_single_message(msg_obj) else {
            continue;
        };
        let key = DedupKey {
            level: parsed.level.clone(),
            code: parsed.code.clone(),
            text: parsed.text.clone(),
            file: parsed.file.clone(),
            line: parsed.line,
            col: parsed.col,
        };
        if seen.insert(key) {
            results.push(parsed);
        }
    }
    results
}

fn parse_single_message(msg_obj: &Value) -> Option<ParsedMessage> {
    let level = msg_obj.get("level")?.as_str()?.to_owned();
    let text = msg_obj.get("message")?.as_str()?.trim().to_owned();
    if is_boilerplate(&level, &text) {
        return None;
    }

    let code = msg_obj
        .get("code")
        .and_then(|c| c.get("code"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let spans = msg_obj
        .get("spans")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let primary = spans
        .iter()
        .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| spans.first());

    let (file, line, col) = extract_primary_loc(primary);
    let secondaries = collect_secondary_spans(spans);
    let suggestions = collect_suggestions(msg_obj, spans);
    let tier = classify_tier(&level, code.as_deref(), &text);

    Some(ParsedMessage {
        tier,
        level,
        code,
        text,
        file,
        line,
        col,
        secondaries,
        suggestions,
    })
}

fn is_boilerplate(level: &str, text: &str) -> bool {
    level == "failure-note"
        || level == "note"
        || level == "help"
        || text.starts_with("aborting due to")
        || text.starts_with("For more information about this error")
        || text.contains("warning emitted")
        || text.contains("warnings emitted")
}

fn extract_primary_loc(primary: Option<&Value>) -> (String, usize, usize) {
    let Some(span) = primary else {
        return ("<unknown>".to_owned(), 1, 1);
    };
    let file = span
        .get("file_name")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .replace('\\', "/");
    let line = span
        .get("line_start")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    let col = span
        .get("column_start")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    (file, line, col)
}

fn collect_secondary_spans(spans: &[Value]) -> Vec<SpanDetail> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for span in spans {
        if span.get("is_primary").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let label = span
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if label.is_empty() {
            continue;
        }
        let line_start = span
            .get("line_start")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1);
        if seen.insert((line_start, label.to_owned())) {
            out.push(SpanDetail {
                line_start,
                label: label.to_owned(),
            });
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

fn collect_suggestions(msg_obj: &Value, spans: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    push_span_suggestions(spans, &mut seen, &mut out);
    if let Some(children) = msg_obj.get("children").and_then(Value::as_array) {
        for child in children {
            if let Some(c_spans) = child.get("spans").and_then(Value::as_array) {
                push_span_suggestions(c_spans, &mut seen, &mut out);
            }
        }
    }
    out
}

fn push_span_suggestions(spans: &[Value], seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
    for span in spans {
        if out.len() >= 3 {
            return;
        }
        let Some(repl) = span.get("suggested_replacement").and_then(Value::as_str) else {
            continue;
        };
        let compact = repl.split_whitespace().collect::<Vec<_>>().join(" ");
        if !compact.is_empty() && seen.insert(compact.clone()) {
            out.push(compact);
        }
    }
}

fn classify_tier(level: &str, code: Option<&str>, text: &str) -> CausalTier {
    if level == "warning" {
        return CausalTier::WarningClippy;
    }
    if let Some(c) = code {
        if matches!(
            c,
            "E0432"
                | "E0433"
                | "E0412"
                | "E0425"
                | "E0422"
                | "E0416"
                | "E0405"
                | "E0428"
                | "E0436"
                | "E0463"
        ) {
            return CausalTier::SyntaxImport;
        }
        if is_rustc_error_code(c) {
            return CausalTier::TypeBorrow;
        }
        return CausalTier::WarningClippy;
    }

    if text.contains("expected ")
        || text.contains("unexpected ")
        || text.contains("cannot find")
        || text.contains("unresolved")
        || text.contains("macro")
        || text.contains("this file contains an unclosed delimiter")
    {
        CausalTier::SyntaxImport
    } else {
        CausalTier::TypeBorrow
    }
}

fn is_rustc_error_code(code: &str) -> bool {
    let Some(rest) = code.strip_prefix('E') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

impl DiagnosticCluster {
    fn from_parsed(msg: ParsedMessage, count: usize) -> Self {
        Self {
            tier: msg.tier,
            level: msg.level,
            code: msg.code,
            text: msg.text,
            file: msg.file,
            line: msg.line,
            col: msg.col,
            count,
            secondaries: msg.secondaries,
            suggestions: msg.suggestions,
        }
    }
}

fn build_clusters(messages: Vec<ParsedMessage>) -> Vec<DiagnosticCluster> {
    let mut tier2_groups: BTreeMap<(Option<String>, String), DiagnosticCluster> = BTreeMap::new();
    let mut clusters = Vec::new();

    for msg in messages {
        if msg.tier == CausalTier::TypeBorrow {
            let key = (msg.code.clone(), normalize_message_template(&msg.text));
            let sec = msg.secondaries.clone();
            let sug = msg.suggestions.clone();
            let entry = tier2_groups
                .entry(key)
                .or_insert_with(|| DiagnosticCluster::from_parsed(msg, 0));
            entry.count += 1;
            merge_secondaries(&mut entry.secondaries, &sec);
            merge_suggestions(&mut entry.suggestions, &sug);
        } else {
            clusters.push(DiagnosticCluster::from_parsed(msg, 1));
        }
    }

    clusters.extend(tier2_groups.into_values());
    clusters.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.code.cmp(&b.code))
    });
    clusters
}

fn merge_secondaries(dst: &mut Vec<SpanDetail>, incoming: &[SpanDetail]) {
    for item in incoming {
        if dst.len() >= 3 {
            return;
        }
        if !dst
            .iter()
            .any(|d| d.line_start == item.line_start && d.label == item.label)
        {
            dst.push(item.clone());
        }
    }
}

fn merge_suggestions(dst: &mut Vec<String>, incoming: &[String]) {
    for item in incoming {
        if dst.len() >= 3 {
            return;
        }
        if !dst.contains(item) {
            dst.push(item.clone());
        }
    }
}

fn normalize_message_template(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some((before, after_open)) = rest.split_once('`') {
        out.push_str(before);
        if let Some((_, tail)) = after_open.split_once('`') {
            out.push_str("`<T>`");
            rest = tail;
        } else {
            out.push('`');
            out.push_str(after_open);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn render_clusters(
    shown: &[DiagnosticCluster],
    total_entries: usize,
    has_e0277: bool,
    suppressed_warnings: usize,
) -> String {
    let mut lines = Vec::new();
    for item in shown {
        let code_tag = item.code.as_deref().unwrap_or("rustc");
        let count_suffix = if item.count > 1 {
            format!(" (x{})", item.count)
        } else {
            String::new()
        };
        lines.push(format!(
            "[{} {code_tag}] {}:{}:{}: {}{count_suffix}",
            item.level, item.file, item.line, item.col, item.text
        ));
        for sec in &item.secondaries {
            lines.push(format!("  @ L{}: {}", sec.line_start, sec.label));
        }
        for sug in &item.suggestions {
            lines.push(format!("  fix: {sug}"));
        }
    }
    if suppressed_warnings > 0 {
        lines.push(format!(
            "suppressed {suppressed_warnings} warning(s) due to compile error(s)"
        ));
    }
    if total_entries > shown.len() {
        lines.push(format!(
            "... +{} more (raw: .archgate/last_fail.log)",
            total_entries - shown.len()
        ));
    } else if has_e0277 && total_entries > 0 {
        lines.push("(raw: .archgate/last_fail.log)".to_owned());
    }
    lines.join("\n")
}
