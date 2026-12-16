use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PreEditError {
    #[error("HOOK_PAYLOAD_INVALID: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedEdit {
    pub raw_path: String,
    pub after_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TextReplacement {
    old_string: String,
    new_string: String,
    replace_all: bool,
}

enum EditMode {
    Overwrite(String),
    Append(String),
    Replacements(Vec<TextReplacement>),
}

fn invalid(msg: impl Into<String>) -> PreEditError {
    PreEditError::Invalid(msg.into())
}

fn extract_raw_path(obj: &Map<String, Value>) -> Result<String, PreEditError> {
    let fp = obj.get("file_path").and_then(Value::as_str);
    let p = obj.get("path").and_then(Value::as_str);
    let chosen = match (fp, p) {
        (Some(a), Some(b)) if a != b => {
            return Err(invalid("conflicting file_path and path fields"));
        }
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => return Err(invalid("missing file_path or path field")),
    };
    if chosen.trim().is_empty() {
        return Err(invalid("target file path is empty"));
    }
    Ok(chosen.to_owned())
}

fn parse_replacement_obj(obj: &Map<String, Value>) -> Result<TextReplacement, PreEditError> {
    let Some(old_val) = obj.get("old_string").and_then(Value::as_str) else {
        return Err(invalid("missing string old_string"));
    };
    if old_val.is_empty() {
        return Err(invalid("old_string must not be empty"));
    }
    let Some(new_val) = obj.get("new_string").and_then(Value::as_str) else {
        return Err(invalid("missing string new_string"));
    };
    let replace_all = match obj.get("replace_all") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(invalid("replace_all must be a boolean")),
    };
    Ok(TextReplacement {
        old_string: old_val.to_owned(),
        new_string: new_val.to_owned(),
        replace_all,
    })
}

fn extract_edit_mode(obj: &Map<String, Value>) -> Result<EditMode, PreEditError> {
    let has_content = obj.contains_key("content");
    let has_single = obj.contains_key("old_string") || obj.contains_key("new_string");
    let has_edits = obj.contains_key("edits");

    let active_modes = u8::from(has_content) + u8::from(has_single) + u8::from(has_edits);
    if active_modes != 1 {
        return Err(invalid("payload must specify exactly one edit format"));
    }

    if has_content {
        let Some(content) = obj.get("content").and_then(Value::as_str) else {
            return Err(invalid("content must be a string"));
        };
        if obj.get("append").and_then(Value::as_bool) == Some(true) {
            return Ok(EditMode::Append(content.to_owned()));
        }
        return Ok(EditMode::Overwrite(content.to_owned()));
    }

    if has_single {
        return Ok(EditMode::Replacements(vec![parse_replacement_obj(obj)?]));
    }

    let Some(items) = obj.get("edits").and_then(Value::as_array) else {
        return Err(invalid("edits must be an array"));
    };
    if items.is_empty() {
        return Err(invalid("edits array must not be empty"));
    }
    let mut list = Vec::with_capacity(items.len());
    for item in items {
        let Some(entry_obj) = item.as_object() else {
            return Err(invalid("each edits item must be an object"));
        };
        list.push(parse_replacement_obj(entry_obj)?);
    }
    Ok(EditMode::Replacements(list))
}

fn apply_replacements(
    before_content: Option<&str>,
    replacements: &[TextReplacement],
) -> Result<String, PreEditError> {
    let Some(initial) = before_content else {
        return Err(invalid(
            "cannot apply old_string/edits replacement to missing file",
        ));
    };
    let mut current = initial.to_owned();
    for step in replacements {
        let match_count = current.matches(&step.old_string).count();
        if match_count == 0 {
            return Err(invalid("old_string not found in target content"));
        }
        if match_count > 1 && !step.replace_all {
            return Err(invalid(format!(
                "ambiguous replacement: matched {match_count} occurrences without replace_all"
            )));
        }
        current = if step.replace_all {
            current.replace(&step.old_string, &step.new_string)
        } else {
            current.replacen(&step.old_string, &step.new_string, 1)
        };
    }
    Ok(current)
}

pub fn extract_payload_path(payload_json: &str) -> Result<String, PreEditError> {
    let value: Value = serde_json::from_str(payload_json)
        .map_err(|err| invalid(format!("malformed JSON payload: {err}")))?;
    let Some(obj) = value.as_object() else {
        return Err(invalid("payload root must be a JSON object"));
    };
    extract_raw_path(obj)
}

pub fn reconstruct_pre_edit(
    payload_json: &str,
    before_content: Option<&str>,
) -> Result<ReconstructedEdit, PreEditError> {
    let value: Value = serde_json::from_str(payload_json)
        .map_err(|err| invalid(format!("malformed JSON payload: {err}")))?;
    let Some(obj) = value.as_object() else {
        return Err(invalid("payload root must be a JSON object"));
    };

    let raw_path = extract_raw_path(obj)?;
    let mode = extract_edit_mode(obj)?;
    let after_content = match mode {
        EditMode::Overwrite(text) => text,
        EditMode::Append(text) => format!("{}{text}", before_content.unwrap_or("")),
        EditMode::Replacements(steps) => apply_replacements(before_content, &steps)?,
    };

    Ok(ReconstructedEdit {
        raw_path,
        after_content,
    })
}

#[cfg(test)]
mod tests {
    use super::reconstruct_pre_edit;

    #[test]
    fn conflicting_paths_and_missing_before_fail_closed() {
        let err_conflict =
            reconstruct_pre_edit(r#"{"file_path":"a.rs","path":"b.rs","content":"x"}"#, None)
                .unwrap_err();
        assert!(err_conflict.to_string().contains("HOOK_PAYLOAD_INVALID"));

        let err_missing = reconstruct_pre_edit(
            r#"{"file_path":"a.rs","old_string":"a","new_string":"b"}"#,
            None,
        )
        .unwrap_err();
        assert!(err_missing.to_string().contains("HOOK_PAYLOAD_INVALID"));
    }
}
