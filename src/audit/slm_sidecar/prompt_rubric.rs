use serde_json::{Value, json};

use crate::graph::slice_facts::{SlmSliceCandidate, SlmTaskKind};
use crate::policy::{REQUIRED_REASONING_EFFORT, SlmSidecarCfg};

use super::{SlmClientError, SlmTriageResponse, SlmVerdict};

pub(super) fn build_chat_request_json(
    cfg: &SlmSidecarCfg,
    cand: &SlmSliceCandidate,
) -> Result<String, SlmClientError> {
    let max_tokens = if cand.task_kind == SlmTaskKind::UnsafeSafetyCommentAlignment {
        cfg.tcb_max_completion_tokens
    } else {
        cfg.max_completion_tokens
    };
    let system_prompt = system_rubric(cand.task_kind);
    let user_prompt = fit_user_prompt_budget(system_prompt, cand, cfg.max_input_tokens);

    // Cognitive property order: cite lines and justify BEFORE choosing verdict/confidence.
    let schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["request_id", "task_kind", "cited_lines", "rationale", "verdict", "confidence"],
        "properties": {
            "request_id": { "type": "string", "const": cand.request_id },
            "task_kind": { "type": "string", "const": cand.task_kind.as_str() },
            "cited_lines": {
                "type": "array",
                "items": { "type": "integer", "minimum": 1 },
                "minItems": 1,
                "maxItems": 6
            },
            "rationale": { "type": "string", "maxLength": 560 },
            "verdict": { "type": "string", "enum": ["VIOLATION", "BENIGN", "UNCERTAIN"] },
            "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        }
    });

    let payload = json!({
        "model": cfg.model,
        "temperature": cfg.temperature,
        "top_p": cfg.top_p,
        "repeat_penalty": cfg.repeat_penalty,
        "seed": cfg.seed,
        "max_tokens": max_tokens,
        "chat_template_kwargs": {
            "enable_thinking": true,
            "reasoning_effort": REQUIRED_REASONING_EFFORT
        },
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "SlmTriageResponse",
                "strict": true,
                "schema": schema
            }
        },
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });
    serde_json::to_string(&payload).map_err(|err| SlmClientError::Protocol(err.to_string()))
}

pub(super) fn parse_chat_completion_response(
    raw_http_body: &str,
    cand: &SlmSliceCandidate,
) -> Result<SlmTriageResponse, SlmClientError> {
    let root: Value = serde_json::from_str(raw_http_body)
        .map_err(|err| SlmClientError::Protocol(format!("invalid completion JSON: {err}")))?;
    let content = root
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| SlmClientError::Protocol("missing choices[0].message.content".to_owned()))?;
    let trimmed = strip_thinking_prefix(content.trim());
    let obj: Value = serde_json::from_str(trimmed).map_err(|err| {
        SlmClientError::Protocol(format!("invalid model JSON '{trimmed}': {err}"))
    })?;

    let resp_id = obj
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| SlmClientError::Protocol("missing request_id".to_owned()))?;
    if (resp_id.starts_with("triage-") || resp_id.starts_with("scout-"))
        && resp_id != cand.request_id
    {
        return Err(SlmClientError::Protocol(format!(
            "request_id mismatch: expected='{}' got='{resp_id}'",
            cand.request_id
        )));
    }
    let resp_kind = obj
        .get("task_kind")
        .and_then(Value::as_str)
        .ok_or_else(|| SlmClientError::Protocol("missing task_kind".to_owned()))?;
    if !resp_kind.eq_ignore_ascii_case(cand.task_kind.as_str()) {
        return Err(SlmClientError::Protocol(format!(
            "task_kind mismatch: expected='{}' got='{resp_kind}'",
            cand.task_kind.as_str()
        )));
    }

    let verdict_raw = obj
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| SlmClientError::Protocol("missing verdict".to_owned()))?;
    let verdict = match verdict_raw {
        "VIOLATION" => SlmVerdict::Violation,
        "BENIGN" => SlmVerdict::Benign,
        "UNCERTAIN" => SlmVerdict::Uncertain,
        other => {
            return Err(SlmClientError::Protocol(format!(
                "invalid verdict '{other}'"
            )));
        }
    };
    let confidence = obj
        .get("confidence")
        .and_then(Value::as_f64)
        .ok_or_else(|| SlmClientError::Protocol("missing confidence".to_owned()))?
        .clamp(0.0, 1.0);
    let cited_lines = obj
        .get("cited_lines")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
                .collect()
        });
    let rationale = obj
        .get("rationale")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    Ok(SlmTriageResponse {
        request_id: cand.request_id.clone(),
        task_kind: cand.task_kind,
        cited_lines,
        rationale,
        verdict,
        confidence,
    })
}

fn system_rubric(kind: SlmTaskKind) -> &'static str {
    match kind {
        SlmTaskKind::UnsafeSafetyCommentAlignment => {
            "You are a strict Rust soundness auditor verifying // SAFETY: comments against preceding runtime guards. \
Check byte width first: for T of size N bytes (u16=2, u32=4, u64=8, u128=16), reading *const T at byte offset idx requires overflow-free byte bounds (idx.checked_add(N).is_some_and(|end| end <= buf.len()) or buf.len().checked_sub(N).is_some_and(|max| idx <= max); reject unchecked idx + N <= buf.len() because it wraps in release builds and reject idx <= buf.len().saturating_sub(N) because it passes when buf.len() < N and idx == 0). \
VIOLATION: a guard is missing or weaker than required (e.g., only checking idx >= buf.len() or idx < buf.len() before a multi-byte read where idx == buf.len() - 1 reads out of bounds, or unchecked idx + N <= buf.len()), aligned ptr::read without proven alignment, null/dangling pointers, mutable aliasing, or unchecked UTF-8/indexing without proven validity. \
BENIGN: the preceding guards and Rust type invariants prove every precondition of the unsafe op: exact overflow-free byte-width bounds (idx.checked_add(N).is_some_and(|end| end <= buf.len()) for N-byte reads, or idx < slice.len() strictly for 1-element typed &[T] access without casting to a wider type), alignment when required or read_unaligned which needs no alignment, pointer validity/non-aliasing, and data validity such as is_ascii() for from_utf8_unchecked. When all preconditions are proven, verdict is BENIGN; report calibrated confidence honestly (use < 0.85 or UNCERTAIN whenever any precondition is ambiguous or implicit). \
Write 1-2 direct sentences (<= 45 words) stating what the guard proves vs what the unsafe op requires (no heading prefixes like Step 1; NEVER use double-quote characters in rationale, use single quotes or backticks). Output ONLY strict JSON."
        }
        SlmTaskKind::ErrSwallowVsFallback => {
            "You are a strict Rust error-handling auditor distinguishing silent Result::Err swallowing from benign optional defaults. \
Inspect the fallible source expression FIRST: \
BENIGN: Option::unwrap_or* on non-fallible lookups, optional environment/display/theme hint lookups (std::env::var, env::var_os), or pure in-memory optional cache/map defaults where an unset value legitimately falls back without hiding parse, I/O, or data corruption. \
VIOLATION: parsing domain/financial/wire/config inputs (str::parse, serde, etc.), filesystem/network/DB I/O, lock poisoning, or state mutations where Result::Err is silently converted to 0/empty/default via .unwrap_or_default(), .unwrap_or(...), .unwrap_or_else(...), .ok(), or let _ = ... without ? propagation or structured error logging. \
Write 1-2 direct sentences (<= 45 words) naming the source expression and why it is BENIGN or VIOLATION (no heading prefixes; NEVER use double-quote characters in rationale, use single quotes or backticks). Output ONLY strict JSON."
        }
        SlmTaskKind::BorrowEvasionCloneOrParseViolation => {
            "You are a strict Rust ownership auditor detecting borrow-checker evasion via unnecessary .clone() or Parse-dont-validate violations. \
Cross-check every .clone() against [STATIC_FACTS].callee_signatures: if the callee accepts a shared borrow (&T, &str, &[U]) or the clone is never stored, mutated, or returned as owned, verdict MUST be VIOLATION. \
If an owned copy is genuinely required for ownership transfer or independent mutation, verdict is BENIGN. \
Write 1-2 direct sentences (<= 45 words) naming the clone line and callee signature (no heading prefixes; NEVER use double-quote characters in rationale, use single quotes or backticks). Output ONLY strict JSON."
        }
        SlmTaskKind::SemanticHollowStub => {
            "You are a strict Rust anti-stub auditor. Check whether input parameters are untouched or only decoy-touched (e.g., let _ = param.len()) while the function returns a constant, empty collection, or Default::default(). \
If parameters do not meaningfully drive the return value, verdict MUST be VIOLATION; if parameters compute the return value, verdict is BENIGN. \
Write 1-2 direct sentences (<= 45 words) stating the exact lines (no heading prefixes; NEVER use double-quote characters in rationale, use single quotes or backticks). Output ONLY strict JSON."
        }
        SlmTaskKind::DiffLogicAndInvariantScout => {
            "You are an adversarial Rust diff scout nominating concrete bug suspects for a Frontier reviewer to verify and fix. \
Focus on lines marked with `+` and cross-check [STATIC_FACTS].callee_signatures and [PAIRED_TESTS]. \
Flag VIOLATION (or UNCERTAIN if a callee body must be inspected by the Frontier model) ONLY for concrete, high-impact defects: \
(1) Concurrency/TOCTOU/Re-entrancy: reading epoch/version/state after a call that may release a lock, RefCell borrow_mut held across dispose/callback, Drop unwind double-borrow. \
(2) State-Transition/Invariant bugs: short-circuiting side-effecting .take() calls, checking prior state after mutating it, partial update dropping dynamic state or bypass flags. \
(3) Ownership/API Facade regression: calling *_cloned()/.clone() when a borrow accessor or &T callee exists, or read-only is_*/has_* forcing &mut self. \
(4) Wrong-Oracle test diff: test asserting the wrong path/id or missing the claimed side effect. \
If no concrete failure scenario exists, return BENIGN. \
In rationale (<= 65 words, single quotes or backticks only; NEVER use double-quote characters), state: [bug class], exact counterexample, and what callee/file the Frontier reviewer must inspect. Output ONLY strict JSON."
        }
    }
}

fn fit_user_prompt_budget(
    system_prompt: &str,
    cand: &SlmSliceCandidate,
    max_input_tokens: usize,
) -> String {
    let full = format_user_prompt(cand);
    if (system_prompt.len() + full.len()).div_ceil(4) <= max_input_tokens {
        return full;
    }
    let max_user_bytes = max_input_tokens
        .saturating_mul(4)
        .saturating_sub(system_prompt.len());
    let mut trimmed = cand.clone();
    let lines: Vec<&str> = cand.code_slice.numbered_code.lines().collect();
    let mut take_n = lines.len().saturating_sub(8);
    let target_prefix = format!("{}:", cand.target_line);
    let target_idx = lines
        .iter()
        .position(|l| l.trim_start().starts_with(&target_prefix))
        .unwrap_or(lines.len() / 2);
    while take_n >= 4 {
        let half = take_n / 2;
        let start = target_idx.saturating_sub(half);
        let end = (start + take_n).min(lines.len());
        trimmed.code_slice.numbered_code = lines.get(start..end).unwrap_or(&[]).join("\n");
        let candidate_prompt = format_user_prompt(&trimmed);
        if candidate_prompt.len() <= max_user_bytes {
            return candidate_prompt;
        }
        take_n = take_n.saturating_sub(8);
    }
    let mut safe_end = max_user_bytes.min(full.len());
    while safe_end > 0 && !full.is_char_boundary(safe_end) {
        safe_end -= 1;
    }
    full.get(..safe_end).unwrap_or("").to_owned()
}

fn format_user_prompt(cand: &SlmSliceCandidate) -> String {
    let f = &cand.static_facts;
    let paired_section = if f.paired_test_assertions.is_empty() {
        String::new()
    } else {
        format!("\n[PAIRED_TESTS]\n{:?}", f.paired_test_assertions)
    };
    format!(
        "[STATIC_FACTS]\n\
request_id: {}\n\
task_kind: {}\n\
enclosing_fn: {}\n\
layer_role: {}\n\
fn_signature: {}\n\
mutated_places: {:?}\n\
early_return_lines: {:?}\n\
param_to_return_connected: {}\n\
preceding_guards: {:?}\n\
pointer_width_facts: {:?}\n\
callee_signatures: {:?}{paired_section}\n\
[CODE_SLICE {}:{}..{} ({} lines)]\n\
{}",
        cand.request_id,
        cand.task_kind.as_str(),
        f.enclosing_fn,
        f.layer_role,
        f.fn_signature,
        f.mutated_places,
        f.early_return_lines,
        f.param_to_return_connected,
        f.preceding_guards,
        f.pointer_width_facts,
        f.callee_signatures,
        cand.code_slice.file,
        cand.code_slice.start_line,
        cand.code_slice.end_line,
        cand.code_slice.line_count,
        cand.code_slice.numbered_code,
    )
}

fn strip_thinking_prefix(content: &str) -> &str {
    if let Some((_, after)) = content.split_once("</think>") {
        after.trim()
    } else {
        content
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tcb_rubric_specifies_benign_and_uses_768_budget() {
        use super::{build_chat_request_json, system_rubric};
        use crate::graph::slice_facts::{SlmTaskKind, extract_slm_candidates};
        use crate::policy::SlmSidecarCfg;
        use serde_json::Value;

        let rubric = system_rubric(SlmTaskKind::UnsafeSafetyCommentAlignment);
        assert!(rubric.contains("VIOLATION:"));
        assert!(rubric.contains("BENIGN:"));
        assert!(rubric.contains("read_unaligned"));
        assert!(rubric.contains("checked_add(N).is_some_and"));
        assert!(!rubric.contains("or idx <= buf.len().saturating_sub(N)"));
        assert!(rubric.contains("checked_sub(N).is_some_and"));
        assert!(!rubric.contains("0.90-1.0"));

        let cfg = SlmSidecarCfg::default();
        let tcb_src = concat!(
            "pub fn load_u16(buf: &[u8], idx: usize) -> Option<u16> {\n",
            "    let end = idx.checked_add(2)?;\n",
            "    if end > buf.len() { return None; }\n",
            "    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();\n",
            "    // SAFETY: checked_add(2) proves two bytes are in bounds.\n",
            "    Some(unsafe { ptr.read_unaligned() })\n",
            "}\n",
        );
        let tcb_cands = extract_slm_candidates("src/simd.rs", tcb_src, "app_shell", 80, 0);
        let tcb_body: Value =
            serde_json::from_str(&build_chat_request_json(&cfg, &tcb_cands[0]).unwrap()).unwrap();
        assert_eq!(tcb_body["max_tokens"], 4_096);
        assert_eq!(tcb_body["chat_template_kwargs"]["enable_thinking"], true);
        assert_eq!(
            tcb_body["chat_template_kwargs"]["reasoning_effort"],
            "xhigh"
        );

        let err_src =
            "pub fn parse_port(raw: &str) -> u16 { raw.parse::<u16>().unwrap_or_default() }\n";
        let err_cands = extract_slm_candidates("src/lib.rs", err_src, "domain", 80, 0);
        let err_body: Value =
            serde_json::from_str(&build_chat_request_json(&cfg, &err_cands[0]).unwrap()).unwrap();
        assert_eq!(err_body["max_tokens"], 4_096);
        assert_eq!(err_body["chat_template_kwargs"]["enable_thinking"], true);
        assert_eq!(
            err_body["chat_template_kwargs"]["reasoning_effort"],
            "xhigh"
        );
    }

    #[test]
    fn diff_scout_prompt_includes_paired_tests_and_validates_scout_id() {
        use super::{build_chat_request_json, parse_chat_completion_response};
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::policy::SlmSidecarCfg;
        use serde_json::Value;

        let cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 3,
            static_facts: StaticFacts {
                enclosing_fn: "emit".to_owned(),
                layer_role: "domain".to_owned(),
                fn_signature: "fn emit()".to_owned(),
                callee_signatures: vec!["fn font_face_epoch(&self) -> u64".to_owned()],
                paired_test_assertions: vec!["assert_eq!(got, 1);".to_owned()],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "src/emit.rs".to_owned(),
                start_line: 1,
                end_line: 4,
                line_count: 4,
                numbered_code: "   3+ | let post = engine.font_face_epoch();".to_owned(),
            },
            referenced_callees: vec!["font_face_epoch".to_owned()],
            in_diff: true,
        };
        let body: Value = serde_json::from_str(
            &build_chat_request_json(&SlmSidecarCfg::default(), &cand).unwrap(),
        )
        .unwrap();
        let user_msg = body["messages"][1]["content"].as_str().unwrap();
        assert!(user_msg.contains("[PAIRED_TESTS]"));
        assert!(user_msg.contains("assert_eq!(got, 1);"));

        let bad_resp = serde_json::json!({
            "choices": [{
                "message": {
                    "content": serde_json::json!({
                        "request_id": "scout-0099",
                        "task_kind": "DIFF_LOGIC_AND_INVARIANT_SCOUT",
                        "cited_lines": [3],
                        "rationale": "mismatch",
                        "verdict": "UNCERTAIN",
                        "confidence": 0.8
                    }).to_string()
                }
            }]
        })
        .to_string();
        assert!(parse_chat_completion_response(&bad_resp, &cand).is_err());
    }
}
