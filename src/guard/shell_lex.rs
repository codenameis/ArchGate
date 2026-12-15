use crate::policy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ShellViolation {
    pub(super) rule: &'static str,
    pub(super) target: String,
    pub(super) cause: String,
    pub(super) detail: String,
    pub(super) fix: String,
}

pub(super) fn block(
    rule: &'static str,
    target: impl Into<String>,
    cause: impl Into<String>,
    detail: impl Into<String>,
    fix: impl Into<String>,
) -> ShellViolation {
    ShellViolation {
        rule,
        target: target.into(),
        cause: cause.into(),
        detail: detail.into(),
        fix: fix.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Segment {
    pub(super) tokens: Vec<String>,
    pub(super) piped_from_prev: bool,
    pub(super) raw: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanDefect {
    CommandSubstitution,
}

pub(super) fn detect_unquoted_substitution(cmd: &str) -> Option<ScanDefect> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while let Some(&ch) = chars.get(i) {
        if !in_single && ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single {
            if ch == '`' {
                return Some(ScanDefect::CommandSubstitution);
            }
            if ch == '$' && chars.get(i + 1).copied() == Some('(') {
                return Some(ScanDefect::CommandSubstitution);
            }
        }
        i += 1;
    }
    None
}

pub(super) fn split_segments(cmd: &str) -> Vec<Segment> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut segments = Vec::new();
    let mut start = 0_usize;
    let mut piped_from_prev = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0_usize;

    while let Some(&ch) = chars.get(i) {
        if !in_single && ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            let next = chars.get(i + 1).copied();
            let sep_info = match (ch, next) {
                ('|', Some('|')) | ('&', Some('&')) => Some((2_usize, false)),
                ('|', _) => Some((1_usize, true)),
                (';' | '\n', _) => Some((1_usize, false)),
                _ => None,
            };
            if let Some((step, is_pipe)) = sep_info {
                let slice: String = chars.get(start..i).unwrap_or(&[]).iter().collect();
                push_segment(&mut segments, &slice, piped_from_prev);
                piped_from_prev = is_pipe;
                i += step;
                start = i;
                continue;
            }
        }
        i += 1;
    }

    let tail: String = chars.get(start..).unwrap_or(&[]).iter().collect();
    push_segment(&mut segments, &tail, piped_from_prev);
    segments
}

fn push_segment(segments: &mut Vec<Segment>, raw_slice: &str, piped_from_prev: bool) {
    let trimmed = raw_slice.trim();
    if trimmed.is_empty() {
        return;
    }
    segments.push(Segment {
        tokens: tokenize_words(trimmed),
        piped_from_prev,
        raw: trimmed.to_owned(),
    });
}

fn tokenize_words(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0_usize;

    while let Some(&ch) = chars.get(i) {
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some((op, step)) = match_operator(&chars, i) {
            tokens.push(op);
            i += step;
            continue;
        }
        let mut word = String::new();
        while let Some(&c) = chars.get(i) {
            if c.is_ascii_whitespace() || match_operator(&chars, i).is_some() {
                break;
            }
            if c == '\'' {
                i += 1;
                while let Some(&sc) = chars.get(i) {
                    i += 1;
                    if sc == '\'' {
                        break;
                    }
                    word.push(sc);
                }
            } else if c == '"' {
                i += 1;
                while let Some(&dc) = chars.get(i) {
                    i += 1;
                    if dc == '"' {
                        break;
                    }
                    if dc == '\\'
                        && let Some(&esc) = chars.get(i)
                    {
                        if matches!(esc, '"' | '\\' | '$' | '`') {
                            word.push(esc);
                            i += 1;
                        } else {
                            word.push('\\');
                        }
                    } else {
                        word.push(dc);
                    }
                }
            } else if c == '\\' {
                i += 1;
                if let Some(&esc) = chars.get(i) {
                    if esc != '\n' {
                        word.push(esc);
                    }
                    i += 1;
                }
            } else {
                word.push(c);
                i += 1;
            }
        }
        tokens.push(word);
    }
    tokens
}

fn match_operator(chars: &[char], idx: usize) -> Option<(String, usize)> {
    let c0 = chars.get(idx).copied()?;
    let c1 = chars.get(idx + 1).copied();
    let c2 = chars.get(idx + 2).copied();

    if c0 == '2' && c1 == Some('>') && c2 == Some('&') && chars.get(idx + 3) == Some(&'1') {
        return Some(("2>&1".to_owned(), 4));
    }
    if c0 == '2' && c1 == Some('>') && c2 == Some('>') {
        return Some(("2>>".to_owned(), 3));
    }
    if c0 == '2' && c1 == Some('>') && c2 == Some('|') {
        return Some(("2>|".to_owned(), 3));
    }
    if c0 == '2' && c1 == Some('>') {
        return Some(("2>".to_owned(), 2));
    }
    if c0 == '&' && c1 == Some('>') && c2 == Some('>') {
        return Some(("&>>".to_owned(), 3));
    }
    if c0 == '&' && c1 == Some('>') && c2 == Some('|') {
        return Some(("&>|".to_owned(), 3));
    }
    if c0 == '&' && c1 == Some('>') {
        return Some(("&>".to_owned(), 2));
    }
    if c0 == '1' && c1 == Some('>') && c2 == Some('>') {
        return Some(("1>>".to_owned(), 3));
    }
    if c0 == '1' && c1 == Some('>') && c2 == Some('|') {
        return Some(("1>|".to_owned(), 3));
    }
    if c0 == '1' && c1 == Some('>') {
        return Some(("1>".to_owned(), 2));
    }
    if c0 == '<' && c1 == Some('<') && c2 == Some('<') {
        return Some(("<<<".to_owned(), 3));
    }
    if c0 == '<' && c1 == Some('<') {
        return Some(("<<".to_owned(), 2));
    }
    if c0 == '>' && c1 == Some('>') {
        return Some((">>".to_owned(), 2));
    }
    if c0 == '>' && c1 == Some('|') {
        return Some((">|".to_owned(), 2));
    }
    if c0 == '>' {
        return Some((">".to_owned(), 1));
    }
    None
}

fn normalize_shell_path(raw: &str) -> String {
    let unquoted = strip_inner_quotes(raw).replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in unquoted.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

pub(super) fn strip_inner_quotes(raw: &str) -> String {
    raw.chars().filter(|&c| c != '"' && c != '\'').collect()
}

pub(super) fn is_protected_or_cargo_target(token: &str) -> Option<String> {
    let norm = normalize_shell_path(token);
    if norm.is_empty() {
        return None;
    }
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if file_name.eq_ignore_ascii_case("Cargo.toml") {
        return Some(norm);
    }
    if policy::is_protected_path(&norm) {
        return Some(norm);
    }
    None
}

pub(super) fn command_basename(token: &str) -> String {
    let norm = normalize_shell_path(token);
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    base.strip_suffix(".exe")
        .unwrap_or(base)
        .to_ascii_lowercase()
}
