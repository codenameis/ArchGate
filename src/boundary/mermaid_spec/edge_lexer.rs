pub(super) fn parse_mermaid_edges(line: &str) -> Vec<(String, String)> {
    let segments = split_arrow_segments(line);
    if segments.len() < 2 {
        return Vec::new();
    }
    let mut node_groups: Vec<Vec<String>> = Vec::with_capacity(segments.len());
    for (idx, seg) in segments.iter().enumerate() {
        let cleaned = if idx + 1 == segments.len() {
            strip_trailing_edge_label(seg)
        } else {
            seg.as_str()
        };
        let group: Vec<String> = split_outside_quotes(cleaned, '&')
            .into_iter()
            .map(extract_node_id)
            .filter(|id| id == "[*]" || is_valid_node_id(id))
            .collect();
        if group.is_empty() {
            return Vec::new();
        }
        node_groups.push(group);
    }
    let mut edges = Vec::new();
    for pair in node_groups.windows(2) {
        let [srcs, dsts] = pair else { continue };
        for s in srcs {
            for d in dsts {
                edges.push((s.clone(), d.clone()));
            }
        }
    }
    edges
}

pub(super) fn toggle_quotes(bytes: &[u8], idx: usize, in_quotes: &mut bool) -> bool {
    if bytes.get(idx).copied() != Some(b'"') {
        return false;
    }
    let mut backslashes = 0usize;
    let mut j = idx;
    while j > 0 && bytes.get(j - 1).copied() == Some(b'\\') {
        backslashes += 1;
        j -= 1;
    }
    if backslashes.is_multiple_of(2) {
        *in_quotes = !*in_quotes;
    }
    true
}

fn split_arrow_segments(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut seg_start = 0usize;
    let mut idx = 0usize;
    let mut in_quotes = false;
    let mut bracket_depth = 0usize;
    while idx < bytes.len() {
        if toggle_quotes(bytes, idx, &mut in_quotes) {
            idx += 1;
            continue;
        }
        if !in_quotes {
            let b = bytes.get(idx).copied().unwrap_or(0);
            match b {
                b'[' | b'(' | b'{' => {
                    bracket_depth += 1;
                    idx += 1;
                    continue;
                }
                b']' | b')' | b'}' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    idx += 1;
                    continue;
                }
                _ => {}
            }
            if bracket_depth == 0
                && let Some(arrow_len) = match_arrow_at(line, idx)
            {
                out.push(line.get(seg_start..idx).unwrap_or("").trim().to_owned());
                idx += arrow_len;
                idx = skip_pipe_label(line, idx);
                seg_start = idx;
                continue;
            }
        }
        idx += 1;
    }
    if !out.is_empty() {
        out.push(line.get(seg_start..).unwrap_or("").trim().to_owned());
    }
    out
}

fn match_arrow_at(line: &str, idx: usize) -> Option<usize> {
    let rest = line.get(idx..)?;
    if rest.starts_with("-->") || rest.starts_with("==>") {
        return Some(3);
    }
    if rest.starts_with("-.->") {
        return Some(4);
    }
    if rest.starts_with("-- ")
        && let Some(end_off) = rest.get(3..)?.find(" -->")
    {
        return Some(3 + end_off + 4);
    }
    if rest.starts_with("-. ")
        && let Some(end_off) = rest.get(3..)?.find(" .->")
    {
        return Some(3 + end_off + 4);
    }
    if rest.starts_with("== ")
        && let Some(end_off) = rest.get(3..)?.find(" ==>")
    {
        return Some(3 + end_off + 4);
    }
    None
}

fn skip_pipe_label(line: &str, mut idx: usize) -> usize {
    let rest = line.get(idx..).unwrap_or("");
    let trimmed = rest.trim_start();
    idx += rest.len() - trimmed.len();
    if let Some(after_open) = trimmed.strip_prefix('|')
        && let Some(close_pos) = after_open.find('|')
    {
        return idx + 1 + close_pos + 1;
    }
    idx
}

fn strip_trailing_edge_label(seg: &str) -> &str {
    let bytes = seg.as_bytes();
    let mut in_quotes = false;
    let mut bracket_depth = 0usize;
    for (idx, ch) in seg.char_indices() {
        if toggle_quotes(bytes, idx, &mut in_quotes) {
            continue;
        }
        match ch {
            '[' | '(' | '{' if !in_quotes => bracket_depth += 1,
            ']' | ')' | '}' if !in_quotes => bracket_depth = bracket_depth.saturating_sub(1),
            ':' if !in_quotes && bracket_depth == 0 => {
                return seg.get(..idx).unwrap_or(seg).trim();
            }
            _ => {}
        }
    }
    seg.trim()
}

fn split_outside_quotes(input: &str, delim: char) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (idx, ch) in input.char_indices() {
        if toggle_quotes(bytes, idx, &mut in_quotes) {
            continue;
        }
        if ch == delim && !in_quotes {
            parts.push(input.get(start..idx).unwrap_or("").trim());
            start = idx + ch.len_utf8();
        }
    }
    parts.push(input.get(start..).unwrap_or("").trim());
    parts
}

pub(super) fn extract_node_id(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('|').trim();
    if trimmed == "[*]" {
        return "[*]".to_owned();
    }
    trimmed
        .split(['[', '(', '{', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

pub(super) fn is_valid_node_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
