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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShellDialect {
    Posix,
    PowerShell,
    CmdLiteral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Segment {
    pub(super) tokens: Vec<String>,
    pub(super) piped_from_prev: bool,
    pub(super) raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedCommand {
    pub(super) segments: Vec<Segment>,
    pub(super) has_unclosed_quote: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanDefect {
    CommandSubstitution,
}

pub(super) fn detect_dialect_substitution(cmd: &str, dialect: ShellDialect) -> Option<ScanDefect> {
    let chars: Vec<char> = cmd.chars().collect();
    match dialect {
        ShellDialect::Posix => detect_posix_substitution(&chars),
        ShellDialect::PowerShell => detect_powershell_substitution(&chars),
        ShellDialect::CmdLiteral => None,
    }
}

fn detect_posix_substitution(chars: &[char]) -> Option<ScanDefect> {
    let mut in_single = false;
    let mut in_double = false;
    let mut open_backtick = false;
    let mut i = 0;

    while let Some(&ch) = chars.get(i) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            if !in_double {
                i += 2;
                continue;
            }
            if let Some(&esc) = chars.get(i + 1)
                && matches!(esc, '"' | '\\' | '$' | '`' | '\n')
            {
                i += 2;
                continue;
            }
        }
        if ch == '\'' && !in_double {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if ch == '`' {
            if open_backtick {
                return Some(ScanDefect::CommandSubstitution);
            }
            open_backtick = true;
            i += 1;
            continue;
        }
        if ch == '$' && chars.get(i + 1).copied() == Some('(') {
            return Some(ScanDefect::CommandSubstitution);
        }
        i += 1;
    }
    None
}

fn detect_powershell_substitution(chars: &[char]) -> Option<ScanDefect> {
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while let Some(&ch) = chars.get(i) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '`' {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if ch == '$' && chars.get(i + 1).copied() == Some('(') {
            return Some(ScanDefect::CommandSubstitution);
        }
        i += 1;
    }
    None
}

pub(super) fn parse_command_dialect(cmd: &str, dialect: ShellDialect) -> ParsedCommand {
    let chars: Vec<char> = cmd.chars().collect();
    let mut segments = Vec::new();
    let mut cur_tokens = Vec::new();
    let mut has_unclosed_quote = false;
    let mut seg_start = 0_usize;
    let mut piped_from_prev = false;
    let mut i = 0_usize;

    while let Some(&ch) = chars.get(i) {
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some((op, step)) = match_operator(&chars, i) {
            cur_tokens.push(op);
            i += step;
            continue;
        }
        if let Some((step, is_pipe)) = match_segment_separator(&chars, i) {
            let raw_slice: String = chars.get(seg_start..i).unwrap_or(&[]).iter().collect();
            push_parsed_segment(
                &mut segments,
                std::mem::take(&mut cur_tokens),
                &raw_slice,
                piped_from_prev,
            );
            piped_from_prev = is_pipe;
            i += step;
            seg_start = i;
            continue;
        }
        let word = consume_word(&chars, &mut i, dialect, &mut has_unclosed_quote);
        cur_tokens.push(word);
    }

    let tail_raw: String = chars.get(seg_start..).unwrap_or(&[]).iter().collect();
    push_parsed_segment(&mut segments, cur_tokens, &tail_raw, piped_from_prev);
    ParsedCommand {
        segments,
        has_unclosed_quote,
    }
}

fn push_parsed_segment(
    segments: &mut Vec<Segment>,
    tokens: Vec<String>,
    raw_slice: &str,
    piped_from_prev: bool,
) {
    let trimmed = raw_slice.trim();
    if tokens.is_empty() && trimmed.is_empty() {
        return;
    }
    segments.push(Segment {
        tokens,
        piped_from_prev,
        raw: trimmed.to_owned(),
    });
}

fn match_segment_separator(chars: &[char], idx: usize) -> Option<(usize, bool)> {
    let c0 = chars.get(idx).copied()?;
    let c1 = chars.get(idx + 1).copied();
    match (c0, c1) {
        ('|', Some('|')) | ('&', Some('&')) => Some((2, false)),
        ('|', _) => Some((1, true)),
        ('&', next) if next != Some('>') => Some((1, false)),
        (';' | '\n', _) => Some((1, false)),
        _ => None,
    }
}

fn consume_word(
    chars: &[char],
    idx: &mut usize,
    dialect: ShellDialect,
    has_unclosed_quote: &mut bool,
) -> String {
    let mut word = String::new();
    while let Some(&c) = chars.get(*idx) {
        if c.is_ascii_whitespace()
            || match_operator(chars, *idx).is_some()
            || match_segment_separator(chars, *idx).is_some()
        {
            break;
        }
        if c == '\'' {
            *idx += 1;
            let mut closed = false;
            while let Some(&sc) = chars.get(*idx) {
                *idx += 1;
                if sc == '\'' {
                    closed = true;
                    break;
                }
                word.push(sc);
            }
            if !closed {
                *has_unclosed_quote = true;
            }
        } else if c == '"' {
            *idx += 1;
            if !consume_double_quoted(chars, idx, dialect, &mut word) {
                *has_unclosed_quote = true;
            }
        } else if (c == '\\' && dialect == ShellDialect::Posix)
            || (c == '`' && dialect == ShellDialect::PowerShell)
        {
            *idx += 1;
            if let Some(&esc) = chars.get(*idx) {
                if esc != '\n' {
                    word.push(esc);
                }
                *idx += 1;
            }
        } else {
            word.push(c);
            *idx += 1;
        }
    }
    word
}

fn consume_double_quoted(
    chars: &[char],
    idx: &mut usize,
    dialect: ShellDialect,
    word: &mut String,
) -> bool {
    while let Some(&dc) = chars.get(*idx) {
        *idx += 1;
        if dc == '"' {
            return true;
        }
        if dialect == ShellDialect::Posix && dc == '\\' {
            match chars.get(*idx).copied() {
                Some('\n') => *idx += 1,
                Some(esc) if matches!(esc, '"' | '\\' | '$' | '`') => {
                    word.push(esc);
                    *idx += 1;
                }
                _ => word.push('\\'),
            }
        } else if dialect == ShellDialect::PowerShell && dc == '`' {
            if let Some(&esc) = chars.get(*idx) {
                if esc != '\n' {
                    word.push(esc);
                }
                *idx += 1;
            }
        } else {
            word.push(dc);
        }
    }
    false
}

fn match_operator(chars: &[char], idx: usize) -> Option<(String, usize)> {
    let c0 = chars.get(idx).copied()?;
    let c1 = chars.get(idx + 1).copied();
    let c2 = chars.get(idx + 2).copied();
    let c3 = chars.get(idx + 3).copied();

    let fixed4 = match (c0, c1, c2, c3) {
        ('2', Some('>'), Some('&'), Some('1')) => Some(("2>&1", 4)),
        ('1', Some('>'), Some('&'), Some('2')) => Some(("1>&2", 4)),
        _ => None,
    };
    if let Some((op, step)) = fixed4 {
        return Some((op.to_owned(), step));
    }

    let op = match (c0, c1, c2) {
        ('2', Some('>'), Some('>')) => Some(("2>>", 3)),
        ('2', Some('>'), Some('|')) => Some(("2>|", 3)),
        ('2', Some('>'), _) => Some(("2>", 2)),
        ('&', Some('>'), Some('>')) => Some(("&>>", 3)),
        ('&', Some('>'), Some('|')) => Some(("&>|", 3)),
        ('&', Some('>'), _) => Some(("&>", 2)),
        ('1', Some('>'), Some('>')) => Some(("1>>", 3)),
        ('1', Some('>'), Some('|')) => Some(("1>|", 3)),
        ('1', Some('>'), _) => Some(("1>", 2)),
        ('>', Some('&'), Some('1')) => Some((">&1", 3)),
        ('>', Some('&'), Some('2')) => Some((">&2", 3)),
        ('<', Some('<'), Some('<')) => Some(("<<<", 3)),
        ('<', Some('<'), _) => Some(("<<", 2)),
        ('>', Some('>'), _) => Some((">>", 2)),
        ('>', Some('|'), _) => Some((">|", 2)),
        ('>', _, _) => Some((">", 1)),
        _ => None,
    };
    op.map(|(s, step)| (s.to_owned(), step))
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
    let unquoted = strip_inner_quotes(token);
    let trimmed = unquoted.trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}
