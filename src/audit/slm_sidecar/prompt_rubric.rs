use serde_json::{Value, json};

use crate::graph::slice_facts::{SlmSliceCandidate, SlmTaskKind};
use crate::policy::{REQUIRED_REASONING_EFFORT, SlmSidecarCfg};

use super::{SlmClientError, SlmTriageResponse, SlmVerdict};

#[derive(Clone, Copy)]
pub(super) enum ReasoningFlavor {
    LegacyXhigh,
    GptOssHarmony,
}

#[derive(Clone, Copy)]
pub(super) enum ResponseFormatMode {
    JsonSchema,
    JsonObject,
}

pub(super) fn build_chat_request_json(
    cfg: &SlmSidecarCfg,
    cand: &SlmSliceCandidate,
) -> Result<String, SlmClientError> {
    build_chat_request_json_with_mode(
        cfg,
        cand,
        ReasoningFlavor::LegacyXhigh,
        ResponseFormatMode::JsonSchema,
    )
}

pub(super) fn build_chat_request_json_with_mode(
    cfg: &SlmSidecarCfg,
    cand: &SlmSliceCandidate,
    flavor: ReasoningFlavor,
    format_mode: ResponseFormatMode,
) -> Result<String, SlmClientError> {
    let max_tokens = if cand.task_kind == SlmTaskKind::UnsafeSafetyCommentAlignment {
        cfg.tcb_max_completion_tokens
    } else {
        cfg.max_completion_tokens
    };
    let mut system_prompt = system_rubric(cand.task_kind).to_owned();
    if matches!(format_mode, ResponseFormatMode::JsonObject) {
        system_prompt.push_str(
            " Return strictly ONE JSON object with keys: request_id (exact string), task_kind (exact string), cited_lines (1..6 positive ints), rationale (string <= 900 chars, no double quotes inside), verdict ('VIOLATION'|'BENIGN'|'UNCERTAIN'), confidence (0.0..1.0).",
        );
    }
    let user_prompt = fit_user_prompt_budget(&system_prompt, cand, cfg.max_input_tokens);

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
            "rationale": { "type": "string", "maxLength": 900 },
            "verdict": { "type": "string", "enum": ["VIOLATION", "BENIGN", "UNCERTAIN"] },
            "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        }
    });
    let response_format = match format_mode {
        ResponseFormatMode::JsonSchema => json!({
            "type": "json_schema",
            "json_schema": {
                "name": "SlmTriageResponse",
                "strict": true,
                "schema": schema
            }
        }),
        ResponseFormatMode::JsonObject => json!({ "type": "json_object" }),
    };
    let chat_template_kwargs = match flavor {
        ReasoningFlavor::GptOssHarmony => {
            json!({ "reasoning_effort": super::server_guard::harmony_reasoning_effort(&cfg.reasoning_effort) })
        }
        ReasoningFlavor::LegacyXhigh => json!({
            "enable_thinking": true,
            "reasoning_effort": REQUIRED_REASONING_EFFORT
        }),
    };

    let payload = json!({
        "model": cfg.model,
        "temperature": cfg.temperature,
        "top_p": cfg.top_p,
        "repeat_penalty": cfg.repeat_penalty,
        "seed": cfg.seed,
        "max_tokens": max_tokens,
        "chat_template_kwargs": chat_template_kwargs,
        "response_format": response_format,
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
    if (resp_id.starts_with("triage-")
        || resp_id.starts_with("scout-")
        || resp_id.starts_with("test-scout-"))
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
            "You are an adversarial Rust principal reviewer hunting hidden side effects and cross-function bugs. \
NEVER judge the `+` diff lines in isolation. Treat every edit as suspect until you cross-check [CODE_SLICE] (including any `-` removed lines) against ALL entries in [LINKED_CONTEXT] (owner_state, sibling_method, sibling_parity, callee_body, caller_site) and [PAIRED_TESTS]. \
Execute this 5-step analysis before deciding: \
(1) State & Side-Effect Ripple: check owner_state and sibling_method for partial-failure non-atomicity (mutating self.* before a fallible call leaving target/cache split), stuck error/diagnostic banners or dirty flags on early Unchanged/revert (Ctrl+Z) returns, and short-circuiting side-effecting .take() calls. \
(2) Dual-Path & Callee Contract Parity: compare against sibling_parity and callee_body for ordering/cascade/hash divergence (e.g. BTreeMap/HashMap vs DFS order), inconsistent filtering (dual-role items skipped in one path), case-sensitivity mismatch (e.g. lowercased keys vs exact extension equality), or redundant expensive work before cheap guards. \
(3) Caller Ripple & Missed Events: check caller_site (and any helper it calls) for polling/watching/invalidation code that misses newly created, deleted, or renamed entries produced or dropped by this function. \
(4) Concurrency, Ownership & Self-Kill Gate: check TOCTOU epoch/lock reads after release, RefCell borrow_mut across callbacks/dispose, Drop unwind double-borrows, *_cloned()/.clone() when a borrow accessor exists, and read-only is_*/has_* taking &mut self. \
(5) Boundary Path & Input Trust: ONLY when security:untrusted_path_io is in [STATIC_FACTS].risk_signals or wire/JSON/IPC/command inputs (file, path, dir, uri) visibly flow into actual filesystem/loader/mount I/O sinks (fs::*, File::*, read_to_string, open, write, mount_*), verify whether an allowlist or canonicalize+starts_with jail guards against arbitrary host file read/write; flag VIOLATION if unvalidated. NEVER demand canonicalize() or path-traversal jails on pure in-memory boolean predicates (is_*/has_* returning bool) or workspace path-matching helpers that perform no filesystem I/O. \
(6) Rename, Prefix & Segment Matching (Concrete Counterexample Trace): when logic:string_or_prefix_match appears in [STATIC_FACTS].risk_signals or the diff edits path/import/segment matching (position, contains, find, starts_with, strip_prefix, slice match), execute a 2-input concrete trace using the exact crate and module names from [DIFF_MANIFEST] and [LINKED_CONTEXT] file_header imports: trace (a) an imported crate path from file_header (e.g. use foo_bar::... -> ['foo_bar', 'sub', 'Type']) and (b) an unrelated local module collision (['crate', 'bar', 'Local'] or '/other/bar/src/x.rs'). If position(|s| *s == 'bar') or unanchored contains('/bar/src/') misses 'foo_bar' or falsely matches 'crate::bar::...', verdict MUST be VIOLATION with the concrete failing input. Anti-FP rule: if the diff replaces an unanchored position/contains on a deleted or renamed name with an anchored prefix/slice match (e.g. match segs { ['foo_bar', ..] | ['foo', 'bar', ..] => ... } or contains('/crates/bar/src/')) matching the new crate/path in file_header or [DIFF_MANIFEST], verdict MUST be BENIGN — do NOT treat dropping the old renamed name or anchoring to the crate prefix as a regression. \
Formal Proof-Obligation Falsification Protocol: when [PROOF_OBLIGATIONS] is present, treat EVERY entry as a formal falsification test (exists x. !P(x)) using [CODE_SLICE] and [LINKED_CONTEXT]. Attempt to construct a concrete failing input, state transition, or call trace violating the claim. If ANY obligation has a concrete violation not refuted by visible guards, bounds, or types, verdict MUST be VIOLATION with confidence >= 0.82 citing the obligation ID and exact counterexample. If EVERY obligation is provably refuted by visible guards or invariants (e.g. clamped upper bound, monotone counter, per-item discriminator branching, handled enum variants), verdict MUST be BENIGN — never rubber-stamp refuted obligations into false positives. \
Return BENIGN ONLY if every concrete failure scenario is refuted by visible guards or type invariants: before returning BENIGN, explicitly refute every [STATIC_FACTS].risk_signals entry and every [LINKED_CONTEXT] snippet (state fields skipped on early return, mutations before fallible or error-enum calls, parity order/filter/case mismatches, and caller_site helpers missing newly created or removed entries). \
When [CODE_SLICE] and [LINKED_CONTEXT] visibly demonstrate the bug, verdict MUST be VIOLATION with confidence >= 0.80 (do not downgrade visible defects to UNCERTAIN). Use UNCERTAIN (with confidence >= 0.75 to escalate) ONLY when a concrete suspected defect depends on an unseen function body absent from [LINKED_CONTEXT]. \
This code already passed rustc + clippy (Rust Edition 2024); never flag modern Rust syntax (e.g. let-chains, #[unsafe(...)], + use<..>) as a syntax error. \
Keep internal reasoning concise (<= 250 words). In rationale (<= 110 words, single quotes or backticks only; NEVER use double-quote characters), state: [bug_class], exact trigger and side-effect sequence, and the linked file:line the Frontier reviewer must inspect or fix. Output ONLY strict JSON."
        }
        SlmTaskKind::TestOracleQuality => {
            "You are an adversarial Rust test-oracle auditor. Do NOT just check whether assertions exist; check whether the assertions in this changed #[test] would actually FAIL if the behavior implied by its name, comments, and test inputs broke. \
Cross-check the test body against [LINKED_CONTEXT] prod_api to spot observable state/geometry/scene/output APIs the test ignored. \
Flag VIOLATION (or UNCERTAIN if a helper body must be checked) if the test: (1) asserts only counters, patch counts, booleans, or .is_ok()/.is_some() without checking the actual mutated layout/style/data/side effect; (2) passes the wrong id/path/arg so it tests a fallback unintentionally; or (3) omits recovery/order-parity assertions for the regression it claims to guard. \
Formal Proof-Obligation Falsification Protocol: when [PROOF_OBLIGATIONS] is present, test each obligation (exists x. !P(x)) against the test body and [LINKED_CONTEXT] prod_api. If a broken implementation or bypassed branch passes every assertion in the test, verdict MUST be VIOLATION (confidence >= 0.82) citing the obligation ID and exact counterexample; return BENIGN only when assertions refute every listed obligation. \
Return BENIGN if assertions directly verify the real observable postconditions. \
In rationale (<= 95 words, single quotes or backticks only; NEVER use double-quote characters), state what broken implementation would falsely pass and which prod_api/assertion is missing. Output ONLY strict JSON."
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
    // Trim lowest-priority trailing [LINKED_CONTEXT] snippets first so primary diff stays intact.
    let mut trimmed = cand.clone();
    while !trimmed.static_facts.linked_context.is_empty() {
        if let Some(last) = trimmed.static_facts.linked_context.last_mut() {
            let lines: Vec<&str> = last.code.lines().collect();
            if lines.len() > 14 {
                last.code = lines.get(..lines.len() / 2).unwrap_or(&[]).join("\n");
                let candidate_prompt = format_user_prompt(&trimmed);
                if candidate_prompt.len() <= max_user_bytes {
                    return candidate_prompt;
                }
                continue;
            }
        }
        trimmed.static_facts.linked_context.pop();
        let candidate_prompt = format_user_prompt(&trimmed);
        if candidate_prompt.len() <= max_user_bytes {
            return candidate_prompt;
        }
    }
    let lines: Vec<&str> = cand.code_slice.numbered_code.lines().collect();
    let mut take_n = lines.len().saturating_sub(8);
    let target_prefix = format!("{}:", trimmed.target_line);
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
    let manifest_section = if f.diff_manifest.is_empty() {
        String::new()
    } else {
        format!("\n[DIFF_MANIFEST]\n{}", f.diff_manifest.join("\n"))
    };
    let obligations_section = if f.proof_obligations.is_empty() {
        String::new()
    } else {
        let lines: Vec<String> = f
            .proof_obligations
            .iter()
            .map(|o| {
                format!(
                    "- [{}][{}] {} | witnesses=[{}] | falsify: {}",
                    o.id,
                    o.axis,
                    o.claim,
                    o.witness_sites.join(", "),
                    o.falsify_prompt
                )
            })
            .collect();
        format!("\n[PROOF_OBLIGATIONS]\n{}", lines.join("\n"))
    };
    let linked_section = if f.linked_context.is_empty() {
        String::new()
    } else {
        let mut buf = String::from("\n[LINKED_CONTEXT]");
        for snip in &f.linked_context {
            let start_s = snip.start_line.to_string();
            let end_s = snip.end_line.to_string();
            for part in [
                "\n--- [LINKED: ",
                &snip.relation,
                " ",
                &snip.symbol,
                " (",
                &snip.file,
                ":",
                &start_s,
                "..",
                &end_s,
                ")] ---\n",
                &snip.code,
            ] {
                buf.push_str(part);
            }
        }
        buf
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
risk_signals: {:?}\n\
param_to_return_connected: {}\n\
preceding_guards: {:?}\n\
pointer_width_facts: {:?}\n\
callee_signatures: {:?}{paired_section}{linked_section}{manifest_section}{obligations_section}\n\
[CODE_SLICE {}:{}..{} ({} lines)]\n\
{}",
        cand.request_id,
        cand.task_kind.as_str(),
        f.enclosing_fn,
        f.layer_role,
        f.fn_signature,
        f.mutated_places,
        f.early_return_lines,
        f.risk_signals,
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

pub(super) fn strip_thinking_prefix(content: &str) -> &str {
    let after_think = if let Some((_, after)) = content.split_once("</think>") {
        after.trim()
    } else {
        content
    };
    let after_harmony =
        if let Some((_, after)) = after_think.rsplit_once("<|channel|>final<|message|>") {
            after.trim()
        } else if let Some((_, after)) = after_think.rsplit_once("<|message|>") {
            after.trim()
        } else {
            after_think
        };
    let no_end = after_harmony
        .split("<|return|>")
        .next()
        .unwrap_or(after_harmony)
        .split("<|end|>")
        .next()
        .unwrap_or(after_harmony)
        .trim();
    let unfenced = if let Some(rest) = no_end.strip_prefix("```json") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else if let Some(rest) = no_end.strip_prefix("```") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else {
        no_end
    };
    if let (Some(start), Some(end)) = (unfenced.find('{'), unfenced.rfind('}'))
        && start <= end
    {
        unfenced.get(start..=end).unwrap_or(unfenced)
    } else {
        unfenced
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

    #[test]
    fn renders_and_trims_linked_context_preserving_primary_diff_slice() {
        use super::fit_user_prompt_budget;
        use crate::graph::slice_facts::{
            LinkedContextSnippet, NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };

        let cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 10,
            static_facts: StaticFacts {
                enclosing_fn: "Session::reload_inner".to_owned(),
                linked_context: vec![
                    LinkedContextSnippet {
                        relation: "owner_state".to_owned(),
                        symbol: "struct Session".to_owned(),
                        file: "src/session.rs".to_owned(),
                        start_line: 1,
                        end_line: 3,
                        code: "   1  | pub struct Session { banner: Option<String> }".to_owned(),
                    },
                    LinkedContextSnippet {
                        relation: "caller_site".to_owned(),
                        symbol: "tick".to_owned(),
                        file: "src/panel.rs".to_owned(),
                        start_line: 10,
                        end_line: 80,
                        code: (1..=60)
                            .map(|i| {
                                format!(
                                    "{i:>4}  | let filler_{i} = \"abcdefghijklmnopqrstuvwxyz\";"
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n"),
                    },
                ],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "src/session.rs".to_owned(),
                start_line: 8,
                end_line: 12,
                line_count: 5,
                numbered_code: "  10+ | if self.hash == prev { return Unchanged; }".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let prompt = fit_user_prompt_budget("sys", &cand, 512);
        assert!(prompt.contains("[LINKED_CONTEXT]"));
        assert!(prompt.contains("owner_state"));
        assert!(prompt.contains("10+ | if self.hash == prev"));
    }

    #[test]
    fn parses_harmony_final_channel_and_fenced_json() {
        use super::{
            ReasoningFlavor, ResponseFormatMode, build_chat_request_json_with_mode,
            parse_chat_completion_response,
        };
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::policy::SlmSidecarCfg;
        use serde_json::Value;

        let cand = SlmSliceCandidate {
            request_id: "test-scout-0001".to_owned(),
            task_kind: SlmTaskKind::TestOracleQuality,
            candidate_rule_id: "RG-SLM-006".to_owned(),
            target_line: 4,
            static_facts: StaticFacts::default(),
            code_slice: NumberedCodeSlice {
                file: "tests/e2e.rs".to_owned(),
                start_line: 1,
                end_line: 6,
                line_count: 6,
                numbered_code: "   4+ | assert_eq!(count, 1);".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let req_json: Value = serde_json::from_str(
            &build_chat_request_json_with_mode(
                &SlmSidecarCfg::default(),
                &cand,
                ReasoningFlavor::GptOssHarmony,
                ResponseFormatMode::JsonObject,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(req_json["chat_template_kwargs"]["reasoning_effort"], "low");
        let med_cfg = SlmSidecarCfg {
            reasoning_effort: "medium".to_owned(),
            ..SlmSidecarCfg::default()
        };
        let med_json: Value = serde_json::from_str(
            &build_chat_request_json_with_mode(
                &med_cfg,
                &cand,
                ReasoningFlavor::GptOssHarmony,
                ResponseFormatMode::JsonObject,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            med_json["chat_template_kwargs"]["reasoning_effort"],
            "medium"
        );
        assert_eq!(req_json["response_format"]["type"], "json_object");

        let harmony_raw = serde_json::json!({
            "choices": [{
                "message": {
                    "content": "<|channel|>analysis<|message|>thinking<|end|><|start|>assistant<|channel|>final<|message|>```json\n{\"request_id\":\"test-scout-0001\",\"task_kind\":\"TEST_ORACLE_QUALITY\",\"cited_lines\":[4],\"rationale\":\"counter only\",\"verdict\":\"VIOLATION\",\"confidence\":0.84}\n```<|return|>"
                }
            }]
        })
        .to_string();
        let parsed = parse_chat_completion_response(&harmony_raw, &cand).unwrap();
        assert_eq!(parsed.request_id, "test-scout-0001");
        assert_eq!(parsed.cited_lines, vec![4]);
    }

    #[test]
    fn format_user_prompt_includes_risk_signals_and_diff_manifest() {
        use super::format_user_prompt;
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        let cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 3,
            static_facts: StaticFacts {
                risk_signals: vec!["logic:string_or_prefix_match".to_owned()],
                diff_manifest: vec!["R old.rs => new.rs".to_owned()],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "src/index.rs".to_owned(),
                start_line: 1,
                end_line: 3,
                line_count: 3,
                numbered_code: "   3+ | segs.iter().position(|s| *s == \"x\")".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let prompt = format_user_prompt(&cand);
        assert!(prompt.contains("risk_signals: [\"logic:string_or_prefix_match\"]"));
        assert!(prompt.contains("[DIFF_MANIFEST]\nR old.rs => new.rs"));
    }

    #[test]
    fn format_user_prompt_renders_proof_obligations() {
        use super::format_user_prompt;
        use crate::graph::slice_facts::{
            NumberedCodeSlice, ProofObligation, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        let cand = SlmSliceCandidate {
            request_id: "scout-0002".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 4,
            static_facts: StaticFacts {
                proof_obligations: vec![ProofObligation {
                    id: "PO-BOUND-001".to_owned(),
                    axis: "BOUND".to_owned(),
                    claim: "clamped width must not exceed viewport width".to_owned(),
                    witness_sites: vec!["src/view.rs:4".to_owned()],
                    falsify_prompt: "test width=120 against max(200.0)".to_owned(),
                }],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "src/view.rs".to_owned(),
                start_line: 1,
                end_line: 5,
                line_count: 5,
                numbered_code: "   4+ | let bw = (w - 24.0).max(200.0);".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let prompt = format_user_prompt(&cand);
        assert!(prompt.contains("[PROOF_OBLIGATIONS]"));
        assert!(prompt.contains("[PO-BOUND-001][BOUND]"));
        assert!(prompt.contains("test width=120 against max(200.0)"));
    }
}
