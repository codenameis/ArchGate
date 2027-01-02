//! Cross-file unified diff parser, Rust/manifest filter, inline hunk builder, and header extractor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::spanned::Spanned;

use crate::graph::rules::attrs_have_cfg_test;
use crate::graph::slice_facts::{LinkedContextSnippet, NumberedCodeSlice};
use crate::policy::normalize_rel_path;
use crate::vcs::VcsBackend;
use crate::workspace::WorkspacePaths;

use super::super::slm_sidecar::CrossFileDiffPacket;

const MAX_MANIFEST_LINES: usize = 20;
const MAX_INLINE_REMOVED_LINES: usize = 24;
const MAX_HEADER_LINES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnifiedHunk {
    new_start: usize,
    new_count: usize,
    lines: Vec<(char, usize, String)>,
}

#[derive(Debug, Default, Clone)]
pub(super) struct ParsedUnifiedDiff {
    manifest: Vec<String>,
    file_hunks: BTreeMap<String, Vec<UnifiedHunk>>,
    raw_sections: Vec<DiffFileSection>,
}

impl ParsedUnifiedDiff {
    pub(super) fn rust_manifest(&self, limit: usize) -> Vec<String> {
        self.raw_sections
            .iter()
            .filter(|s| is_rust_or_manifest_path(&s.rel))
            .take(limit)
            .map(|s| s.manifest_line.clone())
            .collect()
    }

    pub(super) fn inline_slice_for(
        &self,
        rel: &str,
        cur_lines: &[String],
        span: (usize, usize),
        diff_lines: &BTreeSet<usize>,
    ) -> Option<NumberedCodeSlice> {
        let hunks = self.file_hunks.get(rel)?;
        build_inline_diff_slice(rel, cur_lines, span, diff_lines, hunks)
    }
}

#[derive(Debug, Clone)]
struct DiffFileSection {
    status: char,
    rel: String,
    manifest_line: String,
    raw_text: String,
}

#[must_use]
pub(crate) fn is_rust_or_manifest_path(rel: &str) -> bool {
    let norm = normalize_rel_path(rel);
    if norm.is_empty() || norm.starts_with("target/") || norm.contains("/target/") {
        return false;
    }
    Path::new(&norm)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        || norm == "Cargo.toml"
        || norm.ends_with("/Cargo.toml")
}

pub(crate) fn build_cross_file_diff_packet(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    stage3a_summary: Vec<String>,
    max_diff_bytes: usize,
) -> Option<CrossFileDiffPacket> {
    if max_diff_bytes == 0 {
        return None;
    }
    let raw = vcs.unified_diff_since(paths, base_ref).ok()?;
    let parsed = parse_unified_diff(&raw);
    let mut sections: Vec<&DiffFileSection> = parsed
        .raw_sections
        .iter()
        .filter(|sec| is_rust_or_manifest_path(&sec.rel))
        .collect();
    if sections.is_empty() {
        return None;
    }
    // Prioritize modified/renamed/deleted files ahead of newly added files under byte cap.
    sections.sort_by_key(|sec| (sec.status == 'A', sec.rel.as_str()));

    let mut diff_hunks = String::new();
    let mut diff_files = BTreeSet::new();
    let mut all_manifest = Vec::with_capacity(sections.len());
    for sec in sections {
        all_manifest.push(sec.manifest_line.clone());
        let trimmed = sec.raw_text.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        let sep = usize::from(!diff_hunks.is_empty());
        if diff_hunks
            .len()
            .saturating_add(sep)
            .saturating_add(trimmed.len())
            <= max_diff_bytes
        {
            if sep > 0 {
                diff_hunks.push('\n');
            }
            diff_hunks.push_str(trimmed);
            diff_hunks.push('\n');
            diff_files.insert(sec.rel.clone());
        } else if diff_hunks.is_empty() {
            push_truncated_lines(&mut diff_hunks, trimmed, max_diff_bytes);
            if !diff_hunks.is_empty() {
                diff_files.insert(sec.rel.clone());
            }
            break;
        }
    }
    if diff_files.is_empty() || diff_hunks.trim().is_empty() {
        return None;
    }
    let manifest = cap_manifest_lines(&all_manifest, MAX_MANIFEST_LINES);
    Some(CrossFileDiffPacket {
        manifest,
        diff_hunks,
        stage3a_summary,
        diff_files,
    })
}

#[must_use]
pub(super) fn parse_unified_diff(raw: &str) -> ParsedUnifiedDiff {
    let mut parsed = ParsedUnifiedDiff::default();
    let mut current_lines: Vec<&str> = Vec::new();
    for line in raw.lines() {
        if line.starts_with("diff --git ") && !current_lines.is_empty() {
            record_section(&mut parsed, &current_lines);
            current_lines.clear();
        }
        current_lines.push(line);
    }
    if !current_lines.is_empty() {
        record_section(&mut parsed, &current_lines);
    }
    parsed
}

#[must_use]
fn build_inline_diff_slice(
    rel: &str,
    cur_lines: &[String],
    span: (usize, usize),
    diff_lines: &BTreeSet<usize>,
    hunks: &[UnifiedHunk],
) -> Option<NumberedCodeSlice> {
    let start_line = span.0.max(1);
    let end_line = span.1.min(cur_lines.len()).max(start_line);
    let overlapping: Vec<&UnifiedHunk> = hunks
        .iter()
        .filter(|h| {
            let h_end = h
                .new_start
                .saturating_add(h.new_count.max(1).saturating_sub(1));
            h_end >= start_line && h.new_start <= end_line.saturating_add(1)
        })
        .collect();
    if overlapping.is_empty() {
        return None;
    }

    let removed_before = collect_anchored_removals(&overlapping, start_line, end_line);
    let mut out = Vec::with_capacity(end_line.saturating_sub(start_line).saturating_add(12));
    for ln in start_line..=end_line {
        if let Some(removed) = removed_before.get(&ln) {
            for old in removed {
                out.push(format!("   - | {old}"));
            }
        }
        let Some(text) = cur_lines.get(ln.saturating_sub(1)) else {
            continue;
        };
        let mark = if diff_lines.contains(&ln) { '+' } else { ' ' };
        out.push(format!("{ln:>4}{mark} | {text}"));
    }
    if let Some(tail_removed) = removed_before.get(&end_line.saturating_add(1)) {
        for old in tail_removed {
            out.push(format!("   - | {old}"));
        }
    }
    let line_count = out.len();
    Some(NumberedCodeSlice {
        file: rel.to_owned(),
        start_line,
        end_line,
        line_count,
        numbered_code: out.join("\n"),
    })
}

pub(super) fn push_file_header(
    out: &mut Vec<LinkedContextSnippet>,
    used: &mut usize,
    file_lines: Option<&[String]>,
    rel: &str,
    primary_start: usize,
    budget_max: usize,
) {
    if let Some(hdr) = extract_file_header_snippet(file_lines, rel, primary_start, budget_max) {
        *used = used.saturating_add(hdr.code.lines().count());
        out.push(hdr);
    }
}

#[must_use]
fn extract_file_header_snippet(
    file_lines: Option<&[String]>,
    rel: &str,
    primary_start: usize,
    budget_max: usize,
) -> Option<LinkedContextSnippet> {
    if budget_max < 16 || primary_start <= 1 {
        return None;
    }
    let lines = file_lines?;
    let limit = primary_start.saturating_sub(1).min(lines.len());
    let mut captured = Vec::new();
    let mut first_ln = 0usize;
    let mut last_ln = 0usize;
    let mut in_use_stmt = false;
    for (idx, line) in lines.iter().take(limit).enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim_start();
        let starts_header = is_header_item_line(trimmed);
        if starts_header || in_use_stmt {
            if first_ln == 0 {
                first_ln = ln;
            }
            last_ln = ln;
            captured.push(format!("{ln:>4}  | {line}"));
            if captured.len() >= MAX_HEADER_LINES {
                break;
            }
            in_use_stmt = (starts_use_item(trimmed) || in_use_stmt) && !trimmed.contains(';');
        }
    }
    if captured.is_empty() {
        return None;
    }
    Some(LinkedContextSnippet {
        relation: "file_header".to_owned(),
        symbol: "imports/consts".to_owned(),
        file: rel.to_owned(),
        start_line: first_ln,
        end_line: last_ln,
        code: captured.join("\n"),
    })
}

pub(super) struct SliceBuildReq<'a> {
    pub(super) rel: &'a str,
    pub(super) lines: &'a [&'a str],
    pub(super) span: (usize, usize),
    pub(super) diff_lines: &'a BTreeSet<usize>,
    pub(super) before_src: Option<&'a str>,
    pub(super) owner: Option<&'a str>,
    pub(super) fn_name: &'a str,
}

pub(super) fn build_unified_marked_slice(req: &SliceBuildReq<'_>) -> NumberedCodeSlice {
    let start_line = req.span.0.max(1);
    let end_line = req.span.1.min(req.lines.len()).max(start_line);
    let cur = req
        .lines
        .get(start_line.saturating_sub(1)..end_line)
        .unwrap_or(&[]);
    let mut out = Vec::with_capacity(cur.len() + 4);
    if let Some(prev) = req.before_src {
        let removed = collect_removed_fn_lines(prev, req.owner, req.fn_name, cur);
        if !removed.is_empty() {
            out.push("   - | // [removed from base ref]".to_owned());
            out.extend(removed.into_iter().map(|old| format!("   - | {old}")));
        }
    }
    for (idx, text) in cur.iter().enumerate() {
        let ln = start_line + idx;
        let mark = if req.diff_lines.contains(&ln) {
            '+'
        } else {
            ' '
        };
        out.push(format!("{ln:>4}{mark} | {text}"));
    }
    let line_count = out.len();
    NumberedCodeSlice {
        file: req.rel.to_owned(),
        start_line,
        end_line,
        line_count,
        numbered_code: out.join("\n"),
    }
}

fn collect_removed_fn_lines(
    before_src: &str,
    owner: Option<&str>,
    short_fn: &str,
    cur_lines: &[&str],
) -> Vec<String> {
    let Ok(ast) = syn::parse_file(before_src) else {
        return Vec::new();
    };
    let old_lines: Vec<&str> = before_src.lines().collect();
    let Some((s, e)) = find_fn_span_in_items(&ast.items, owner, short_fn) else {
        return Vec::new();
    };
    let cur_set: BTreeSet<&str> = cur_lines.iter().map(|l| l.trim()).collect();
    old_lines
        .get(s.saturating_sub(1)..e.min(old_lines.len()))
        .unwrap_or(&[])
        .iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !matches!(t, "{" | "}") && !cur_set.contains(t)
        })
        .take(16)
        .map(|l| (*l).to_owned())
        .collect()
}

fn find_fn_span_in_items(
    items: &[syn::Item],
    owner: Option<&str>,
    short_fn: &str,
) -> Option<(usize, usize)> {
    for item in items {
        match item {
            syn::Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content
                    && let Some(hit) = find_fn_span_in_items(inner, owner, short_fn)
                {
                    return Some(hit);
                }
            }
            syn::Item::Fn(f) if owner.is_none() && f.sig.ident == short_fn => {
                return Some((
                    f.sig.span().start().line.max(1),
                    f.block.span().end().line.max(1),
                ));
            }
            syn::Item::Impl(imp)
                if !attrs_have_cfg_test(&imp.attrs)
                    && impl_owner_name(&imp.self_ty).as_deref() == owner =>
            {
                if let Some(hit) = imp.items.iter().find_map(|ii| match ii {
                    syn::ImplItem::Fn(f) if f.sig.ident == short_fn => Some((
                        f.sig.span().start().line.max(1),
                        f.block.span().end().line.max(1),
                    )),
                    _ => None,
                }) {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }
    None
}

fn impl_owner_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn record_section(parsed: &mut ParsedUnifiedDiff, lines: &[&str]) {
    let Some(header) = parse_section_header(lines) else {
        return;
    };
    let hunks = parse_section_hunks(lines);
    let manifest_line = match header.status {
        'R' => format!("R {} => {}", header.old_rel, header.new_rel),
        'D' => format!("D {}", header.old_rel),
        other => format!("{other} {}", header.new_rel),
    };
    let rel = if header.status == 'D' {
        header.old_rel
    } else {
        header.new_rel
    };
    parsed.manifest.push(manifest_line.clone());
    if !hunks.is_empty() {
        parsed
            .file_hunks
            .entry(rel.clone())
            .or_default()
            .extend(hunks);
    }
    parsed.raw_sections.push(DiffFileSection {
        status: header.status,
        rel,
        manifest_line,
        raw_text: lines.join("\n"),
    });
}

struct SectionHeader {
    status: char,
    old_rel: String,
    new_rel: String,
}

fn parse_section_header(lines: &[&str]) -> Option<SectionHeader> {
    let mut old_rel = String::new();
    let mut new_rel = String::new();
    let mut rename_from = None;
    let mut rename_to = None;
    let mut is_new = false;
    let mut is_del = false;

    for line in lines {
        if line.starts_with("@@ ") {
            break;
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            rename_from = Some(normalize_rel_path(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            rename_to = Some(normalize_rel_path(rest.trim()));
        } else if line.starts_with("new file mode ") {
            is_new = true;
        } else if line.starts_with("deleted file mode ") {
            is_del = true;
        } else if let Some(rest) = line.strip_prefix("--- ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                is_new = true;
            } else {
                old_rel = normalize_diff_side(trimmed, "a/");
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                is_del = true;
            } else {
                new_rel = normalize_diff_side(trimmed, "b/");
            }
        }
    }

    if let (Some(from), Some(to)) = (rename_from, rename_to) {
        return Some(SectionHeader {
            status: 'R',
            old_rel: from,
            new_rel: to,
        });
    }
    if old_rel.is_empty() && new_rel.is_empty() {
        return None;
    }
    let status = if is_new {
        'A'
    } else if is_del {
        'D'
    } else {
        'M'
    };
    Some(SectionHeader {
        status,
        old_rel: if old_rel.is_empty() {
            new_rel.clone()
        } else {
            old_rel
        },
        new_rel: if new_rel.is_empty() {
            old_rel_fallback(lines)
        } else {
            new_rel
        },
    })
}

fn old_rel_fallback(lines: &[&str]) -> String {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("--- "))
        .map_or_default(|s| normalize_diff_side(s.trim(), "a/"))
}

fn normalize_diff_side(raw: &str, prefix: &str) -> String {
    let clean = raw.strip_prefix(prefix).unwrap_or(raw);
    normalize_rel_path(clean)
}

fn parse_section_hunks(lines: &[&str]) -> Vec<UnifiedHunk> {
    let mut hunks = Vec::new();
    let mut current: Option<UnifiedHunk> = None;
    let mut cur_new_ln = 0usize;

    for line in lines {
        if let Some((new_start, new_count)) = parse_hunk_header(line) {
            if let Some(prev) = current.take() {
                hunks.push(prev);
            }
            cur_new_ln = new_start;
            current = Some(UnifiedHunk {
                new_start,
                new_count,
                lines: Vec::new(),
            });
            continue;
        }
        let Some(hunk) = current.as_mut() else {
            continue;
        };
        if let Some(text) = line.strip_prefix('+') {
            hunk.lines.push(('+', cur_new_ln, text.to_owned()));
            cur_new_ln = cur_new_ln.saturating_add(1);
        } else if let Some(text) = line.strip_prefix('-') {
            hunk.lines.push(('-', 0, text.to_owned()));
        } else if let Some(text) = line.strip_prefix(' ') {
            hunk.lines.push((' ', cur_new_ln, text.to_owned()));
            cur_new_ln = cur_new_ln.saturating_add(1);
        }
    }
    if let Some(prev) = current {
        hunks.push(prev);
    }
    hunks
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let (_, after_plus) = rest.split_once('+')?;
    let new_range = after_plus.split(' ').next()?;
    let (start_s, count_s) = match new_range.split_once(',') {
        Some((s, c)) => (s, c),
        None => (new_range, "1"),
    };
    let new_start = start_s.parse::<usize>().ok()?;
    let new_count = count_s.parse::<usize>().ok()?;
    Some((new_start, new_count))
}

fn collect_anchored_removals(
    overlapping: &[&UnifiedHunk],
    start_line: usize,
    end_line: usize,
) -> BTreeMap<usize, Vec<String>> {
    let mut removed_before: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut total_emitted = 0usize;
    let tail_anchor = end_line.saturating_add(1);

    for hunk in overlapping {
        let mut pending: Vec<String> = Vec::new();
        let mut last_new = hunk.new_start.max(start_line);
        for (tag, new_ln, text) in &hunk.lines {
            if total_emitted >= MAX_INLINE_REMOVED_LINES {
                return removed_before;
            }
            if *tag == '-' {
                pending.push(text.clone());
                continue;
            }
            if !pending.is_empty() {
                let anchor = (*new_ln).clamp(start_line, tail_anchor);
                flush_pending(
                    &mut removed_before,
                    anchor,
                    &mut pending,
                    &mut total_emitted,
                );
            }
            last_new = (*new_ln).saturating_add(1);
        }
        if !pending.is_empty() {
            let anchor = last_new.clamp(start_line, tail_anchor);
            flush_pending(
                &mut removed_before,
                anchor,
                &mut pending,
                &mut total_emitted,
            );
        }
    }
    removed_before
}

fn flush_pending(
    map: &mut BTreeMap<usize, Vec<String>>,
    anchor: usize,
    pending: &mut Vec<String>,
    total_emitted: &mut usize,
) {
    let slot = map.entry(anchor).or_default();
    for line in pending.drain(..) {
        if *total_emitted >= MAX_INLINE_REMOVED_LINES {
            return;
        }
        slot.push(line);
        *total_emitted += 1;
    }
}

fn is_header_item_line(trimmed: &str) -> bool {
    starts_use_item(trimmed)
        || trimmed.starts_with("const ")
        || trimmed.starts_with("pub const ")
        || trimmed.starts_with("pub(crate) const ")
        || trimmed.starts_with("static ")
        || trimmed.starts_with("pub static ")
}

fn starts_use_item(trimmed: &str) -> bool {
    trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("pub(crate) use ")
        || trimmed.starts_with("pub(super) use ")
}

fn cap_manifest_lines(all: &[String], max_lines: usize) -> Vec<String> {
    if all.len() <= max_lines {
        return all.to_vec();
    }
    let keep = max_lines.saturating_sub(1);
    let mut out = all.get(..keep).unwrap_or(&[]).to_vec();
    out.push(format!(
        "... (+{} more files)",
        all.len().saturating_sub(keep)
    ));
    out
}

fn push_truncated_lines(dst: &mut String, text: &str, max_bytes: usize) {
    for line in text.lines() {
        let extra = line.len().saturating_add(1);
        if dst.len().saturating_add(extra) > max_bytes {
            break;
        }
        dst.push_str(line);
        dst.push('\n');
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_renames_filters_non_rust_and_builds_inline_hunks() {
        use super::{build_inline_diff_slice, is_rust_or_manifest_path, parse_unified_diff};
        use std::collections::BTreeSet;
        let raw = concat!(
            "diff --git a/crates/alpha/src/old.rs b/crates/beta/src/new.rs\n",
            "similarity index 80%\n",
            "rename from crates/alpha/src/old.rs\n",
            "rename to crates/beta/src/new.rs\n",
            "--- a/crates/alpha/src/old.rs\n",
            "+++ b/crates/beta/src/new.rs\n",
            "@@ -1,4 +1,4 @@\n",
            " pub fn map(s: &str) -> bool {\n",
            "-    s.contains(\"/alpha/src/\")\n",
            "+    s.contains(\"/beta/src/\")\n",
            " }\n",
            "diff --git a/web/app.js b/web/app.js\n",
            "--- a/web/app.js\n",
            "+++ b/web/app.js\n",
            "@@ -1,1 +1,1 @@\n",
            "-const x = 1;\n",
            "+const x = 2;\n",
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "--- a/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -1,1 +1,1 @@\n",
            "-edition = \"2021\"\n",
            "+edition = \"2024\"\n",
        );
        let parsed = parse_unified_diff(raw);
        assert_eq!(parsed.manifest.len(), 3);
        assert_eq!(
            parsed.manifest[0],
            "R crates/alpha/src/old.rs => crates/beta/src/new.rs"
        );
        assert!(is_rust_or_manifest_path("crates/beta/src/new.rs"));
        assert!(is_rust_or_manifest_path("Cargo.toml"));
        assert!(is_rust_or_manifest_path("crates/beta/Cargo.toml"));
        assert!(!is_rust_or_manifest_path("web/app.js"));
        assert!(!is_rust_or_manifest_path("target/debug/gen.rs"));

        let cur = vec![
            "pub fn map(s: &str) -> bool {".to_owned(),
            "    s.contains(\"/beta/src/\")".to_owned(),
            "}".to_owned(),
        ];
        let diff_lines = BTreeSet::from([2_usize]);
        let hunks = parsed.file_hunks.get("crates/beta/src/new.rs").unwrap();
        let slice =
            build_inline_diff_slice("crates/beta/src/new.rs", &cur, (1, 3), &diff_lines, hunks)
                .unwrap();
        let lines: Vec<&str> = slice.numbered_code.lines().collect();
        assert_eq!(lines[0], "   1  | pub fn map(s: &str) -> bool {");
        assert_eq!(lines[1], "   - |     s.contains(\"/alpha/src/\")");
        assert_eq!(lines[2], "   2+ |     s.contains(\"/beta/src/\")");
        assert_eq!(lines[3], "   3  | }");
    }

    #[test]
    fn extracts_file_header_imports_and_consts_before_function() {
        use super::extract_file_header_snippet;
        let lines: Vec<String> = [
            "use std::path::Path;",
            "use beta_core::{",
            "    Foo,",
            "    Bar,",
            "};",
            "const PREFIX: &str = \"/beta/src/\";",
            "",
            "pub fn resolve(p: &Path) -> bool {",
            "    p.to_string_lossy().contains(PREFIX)",
            "}",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let hdr = extract_file_header_snippet(Some(&lines), "src/lib.rs", 8, 200).unwrap();
        assert_eq!(hdr.relation, "file_header");
        assert!(hdr.code.contains("use beta_core::{"));
        assert!(hdr.code.contains("    Bar,"));
        assert!(hdr.code.contains("const PREFIX: &str = \"/beta/src/\";"));
        assert!(!hdr.code.contains("pub fn resolve"));
        assert!(extract_file_header_snippet(Some(&lines), "src/lib.rs", 8, 8).is_none());
    }
}
