use std::collections::BTreeMap;

use prost::Message;

use archgate::scip::{
    RawDocument, RawIndex, RawSymbolInformation, ReceiverAccess, ScipError, ScipMode,
    ScipNetworkMode, ScipRunOptions, ScipStatus, ScipSymbolKey, ScipToolStrictness,
    decode_scip_bytes, parse_receiver_access, probe_rust_analyzer, run_rust_analyzer_scip,
};
use archgate::workspace::WorkspacePaths;

use crate::fixtures::make_temp_crate;

fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_len_bytes(buf: &mut Vec<u8>, field_num: u32, payload: &[u8]) {
    push_varint(buf, u64::from((field_num << 3) | 2));
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn push_varint_field(buf: &mut Vec<u8>, field_num: u64, val: u64) {
    push_varint(buf, field_num << 3);
    push_varint(buf, val);
}

fn push_packed_varints(buf: &mut Vec<u8>, field_num: u32, nums: &[u64]) {
    let mut inner = Vec::new();
    for &n in nums {
        push_varint(&mut inner, n);
    }
    push_len_bytes(buf, field_num, &inner);
}

#[test]
fn scip_decodes_hand_encoded_wire_tags_skipped_tag2_and_ranges() {
    let mut rel_bytes = Vec::new();
    push_len_bytes(&mut rel_bytes, 1, b"rust-analyzer cargo pkg 0.1.0 Base#");
    push_varint_field(&mut rel_bytes, 2, 1);
    push_varint_field(&mut rel_bytes, 3, 1);

    let mut sig_doc = Vec::new();
    push_len_bytes(&mut sig_doc, 5, b"impl Foo\npub fn bump(&mut self)");

    let mut sym_info = Vec::new();
    push_len_bytes(
        &mut sym_info,
        1,
        b"rust-analyzer cargo pkg 0.1.0 Foo#bump().",
    );
    // Tag 2 omitted on SymbolInformation per official scip.proto
    push_len_bytes(&mut sym_info, 3, b"Mutates self.");
    push_len_bytes(&mut sym_info, 4, &rel_bytes);
    push_varint_field(&mut sym_info, 5, 6);
    push_len_bytes(&mut sym_info, 6, b"bump");
    push_len_bytes(&mut sym_info, 7, &sig_doc);
    push_len_bytes(&mut sym_info, 8, b"rust-analyzer cargo pkg 0.1.0 Foo#");

    let mut occ = Vec::new();
    push_packed_varints(&mut occ, 1, &[0, 4, 8]);
    push_len_bytes(&mut occ, 2, b"rust-analyzer cargo pkg 0.1.0 Foo#bump().");
    push_varint_field(&mut occ, 3, 1);
    push_packed_varints(&mut occ, 7, &[0, 0, 3, 1]);

    let mut doc = Vec::new();
    push_len_bytes(&mut doc, 1, br"src\lib.rs");
    push_len_bytes(&mut doc, 4, b"rust");
    push_len_bytes(&mut doc, 2, &occ);
    push_len_bytes(&mut doc, 3, &sym_info);

    let mut meta = Vec::new();
    push_len_bytes(&mut meta, 3, b"file:///repo");

    let mut index_bytes = Vec::new();
    push_len_bytes(&mut index_bytes, 1, &meta);
    push_len_bytes(&mut index_bytes, 2, &doc);

    let decoded = decode_scip_bytes(&index_bytes).unwrap();
    assert_eq!(decoded.project_root, "file:///repo");
    assert_eq!(decoded.documents.len(), 1);
    let parsed_doc = &decoded.documents[0];
    assert_eq!(parsed_doc.relative_path, "src/lib.rs");
    assert_eq!(parsed_doc.occurrences.len(), 1);
    assert!(parsed_doc.occurrences[0].is_definition());
    let range = parsed_doc.occurrences[0].range.unwrap();
    assert_eq!(range.start_line, 1);
    assert_eq!(range.end_col, 8);
    let enclosing = parsed_doc.occurrences[0].enclosing_range.unwrap();
    assert_eq!(enclosing.start_line, 1);
    assert_eq!(enclosing.end_line, 4);

    let sym = &parsed_doc.symbols[0];
    assert_eq!(sym.display_name, "bump");
    assert_eq!(sym.receiver_access, Some(ReceiverAccess::Write));
    assert!(sym.relationships[0].is_reference());
    assert!(sym.relationships[0].is_implementation());
}

#[test]
fn scip_isolates_local_symbols_by_document() {
    let raw = RawIndex {
        metadata: None,
        documents: vec![
            RawDocument {
                language: "rust".to_owned(),
                relative_path: "src/a.rs".to_owned(),
                occurrences: Vec::new(),
                symbols: vec![RawSymbolInformation {
                    symbol: "local 0".to_owned(),
                    documentation: Vec::new(),
                    relationships: Vec::new(),
                    kind: 0,
                    display_name: "a_var".to_owned(),
                    signature_documentation: None,
                    enclosing_symbol: String::new(),
                }],
                text: String::new(),
                position_encoding: 0,
            },
            RawDocument {
                language: "rust".to_owned(),
                relative_path: "src/b.rs".to_owned(),
                occurrences: Vec::new(),
                symbols: vec![RawSymbolInformation {
                    symbol: "local 0".to_owned(),
                    documentation: Vec::new(),
                    relationships: Vec::new(),
                    kind: 0,
                    display_name: "b_var".to_owned(),
                    signature_documentation: None,
                    enclosing_symbol: String::new(),
                }],
                text: String::new(),
                position_encoding: 0,
            },
        ],
        external_symbols: Vec::new(),
    };

    let bytes = raw.encode_to_vec();
    let index = decode_scip_bytes(&bytes).unwrap();
    let mut by_key: BTreeMap<ScipSymbolKey, String> = BTreeMap::new();
    for doc in index.documents {
        for sym in doc.symbols {
            by_key.insert(sym.key, sym.display_name);
        }
    }
    assert_eq!(by_key.len(), 2);
    assert_eq!(
        by_key
            .get(&ScipSymbolKey::from_raw("src/a.rs", "local 0"))
            .map(String::as_str),
        Some("a_var")
    );
    assert_eq!(
        by_key
            .get(&ScipSymbolKey::from_raw("src/b.rs", "local 0"))
            .map(String::as_str),
        Some("b_var")
    );
}

#[test]
fn scip_signature_parser_classifies_all_receiver_patterns() {
    let multi = "impl Store\n#[must_use]\npub async unsafe fn save<'a>(\n    &'a mut self,\n    id: u64,\n) -> bool;";
    assert_eq!(parse_receiver_access(multi), Some(ReceiverAccess::Write));
    assert_eq!(
        parse_receiver_access("trait P\nfn pin_mut(self: Pin<&mut Self>);"),
        Some(ReceiverAccess::Write)
    );
    assert_eq!(
        parse_receiver_access("fn into_inner(self) -> i32;"),
        Some(ReceiverAccess::ConsumingWrite)
    );
    assert_eq!(
        parse_receiver_access("fn take_mut(mut self);"),
        Some(ReceiverAccess::ConsumingWrite)
    );
    assert_eq!(
        parse_receiver_access("fn boxed(self: Box<Self>);"),
        Some(ReceiverAccess::ConsumingWrite)
    );
    assert_eq!(
        parse_receiver_access("fn pin_boxed(self: Pin<Box<Self>>);"),
        Some(ReceiverAccess::ConsumingWrite)
    );
    assert_eq!(
        parse_receiver_access("crate::mod_a::Item\nfn read(&self) -> usize;"),
        Some(ReceiverAccess::Read)
    );
    assert_eq!(
        parse_receiver_access("fn pin_ref(self: Pin<&Self>);"),
        Some(ReceiverAccess::Read)
    );
    assert_eq!(
        parse_receiver_access("fn shared_arc(self: Arc<Self>);"),
        Some(ReceiverAccess::Read)
    );
    assert_eq!(
        parse_receiver_access("fn shared_rc(self: Rc<Self>);"),
        Some(ReceiverAccess::Read)
    );
    assert_eq!(
        parse_receiver_access("fn shared_weak(self: Weak<Self>);"),
        Some(ReceiverAccess::Read)
    );
    assert_eq!(parse_receiver_access("fn free_fn(x: &mut i32);"), None);
}

#[test]
fn scip_runner_respects_mode_and_probes_local_rust_analyzer() {
    let tmp = make_temp_crate(
        "scip_probe_demo",
        &[(
            "src/lib.rs",
            "pub struct S;\nimpl S { pub fn inc(&mut self) {} }\n",
        )],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

    let off = run_rust_analyzer_scip(
        &paths,
        &ScipRunOptions {
            mode: ScipMode::Off,
            ..ScipRunOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(off, ScipStatus::SkippedNoScip { .. }));

    if probe_rust_analyzer(&paths) {
        let loaded = run_rust_analyzer_scip(&paths, &ScipRunOptions::default()).unwrap();
        assert!(matches!(loaded, ScipStatus::Loaded(idx) if !idx.documents.is_empty()));
        assert!(!tmp.path().join("index.scip").exists());
    } else {
        let auto = run_rust_analyzer_scip(&paths, &ScipRunOptions::default()).unwrap();
        assert!(matches!(auto, ScipStatus::SkippedNoScip { .. }));

        let on_err = run_rust_analyzer_scip(
            &paths,
            &ScipRunOptions {
                mode: ScipMode::On,
                strict_tools: ScipToolStrictness::Strict,
                network: ScipNetworkMode::Offline,
            },
        )
        .unwrap_err();
        assert!(matches!(on_err, ScipError::MissingRustAnalyzer));
    }
}

#[test]
fn v61_signals_call_triangle_and_cqs_effect_positive_and_negative() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let lib_src = concat!(
        "fn shared_helper(v: i32) -> i32 { v + 1 }\n",
        "fn delegate_b(x: i32) -> i32 { shared_helper(x) }\n",
        "pub fn caller_triangle(z: i32) -> i32 { delegate_b(z) + shared_helper(z) }\n",
        "pub fn caller_diff_args(z: i32) -> i32 { delegate_b(z) + shared_helper(z + 1) }\n",
        "pub fn caller_cond(z: i32, flag: bool) -> i32 {\n",
        "    let extra = if flag { shared_helper(z) } else { 0 };\n",
        "    delegate_b(z) + extra\n}\n",
        "fn save_payload(p: &std::path::Path) -> std::io::Result<()> { std::fs::write(p, b\"x\") }\n",
        "pub fn check_direct_write(p: &std::path::Path) -> std::io::Result<()> { std::fs::write(p, b\"y\") }\n",
        "pub fn validate_one_hop(p: &std::path::Path) -> std::io::Result<()> { save_payload(p) }\n",
        "pub fn is_pure_check(v: i32) -> bool { v > 0 }\n",
    );
    let repo = make_temp_crate("v61_tri_cqs", &[("src/lib.rs", lib_src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.report.status, "issues");
    let sigs = res.report.signals.unwrap();
    let tris: Vec<&str> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-CALL-TRIANGLE-001")
        .map(|s| s.detail.as_str())
        .collect();
    assert_eq!(tris, vec!["caller_triangle -> delegate_b -> shared_helper"]);
    let cqs: Vec<&str> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-CQS-EFFECT-001")
        .map(|s| s.detail.as_str())
        .collect();
    assert!(cqs.contains(&"check_direct_write -> std::fs::write"));
    assert!(cqs.contains(&"validate_one_hop -> save_payload"));
    assert!(!cqs.iter().any(|d| d.contains("is_pure_check")));
}

#[test]
fn v61_signals_cmd_swallow_and_post_truncate_ast_and_display_cap() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let lib_src = concat!(
        "fn make_list() -> Result<Vec<i32>, ()> { Ok(vec![1, 2, 3]) }\n",
        "pub fn cmd_cases(out: std::process::Output) -> Result<i32, ()> {\n",
        "    let _ = out.status.success().then(|| 1);\n",
        "    let _ = out.status.success().then_some(2);\n",
        "    if out.status.success() { let _ = 1; }\n",
        "    if out.status.success() { Ok(0) } else { Err(()) }\n}\n",
        "pub fn trunc_cases() -> Result<(), ()> {\n",
        "    let mut direct_vec = vec![1, 2];\n    direct_vec.truncate(1);\n",
        "    let mut fn_vec = make_list()?;\n    fn_vec.truncate(1);\n",
        "    let mut ok_str = String::from(\"hello\");\n    ok_str.truncate(2);\n",
        "    let mut display_vec = vec![1, 2, 3];\n    let _len = display_vec.len();\n    display_vec.truncate(2);\n",
        "    let mut ext_vec = ext::opaque();\n    ext_vec.truncate(1);\n    Ok(())\n}\n",
    );
    let repo = make_temp_crate("v61_expr_ast", &[("src/lib.rs", lib_src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 0);
    let sigs = res.report.signals.unwrap();
    let cmd_lines: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-CMD-SWALLOW-001")
        .map(|s| s.line)
        .collect();
    assert_eq!(cmd_lines, vec![3, 4, 5]);
    let truncs: Vec<&str> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-POST-TRUNCATE-001")
        .map(|s| s.detail.as_str())
        .collect();
    assert_eq!(truncs, vec!["direct_vec.truncate()", "fn_vec.truncate()"]);
    assert!(
        res.report
            .skipped
            .iter()
            .any(|s| s == "SIG-POST-TRUNCATE-001:src/lib.rs:19:unresolved_receiver_without_scip")
    );
}

#[test]
fn v61_signals_post_truncate_scip_resolution_vec_vs_string() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit_with_scip};
    use archgate::scip::RawOccurrence;
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let lib_src = concat!(
        "pub fn trunc_ext() {\n",
        "    let mut ext_vec = ext::opaque();\n",
        "    ext_vec.truncate(1);\n",
        "    let mut ext_str = ext::opaque();\n",
        "    ext_str.truncate(1);\n}\n",
    );
    let repo = make_temp_crate("v61_expr_scip", &[("src/lib.rs", lib_src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let raw = RawIndex {
        metadata: None,
        documents: vec![RawDocument {
            relative_path: "src/lib.rs".to_owned(),
            occurrences: vec![
                RawOccurrence {
                    range: vec![2, 12, 20],
                    symbol: "rust-analyzer cargo alloc 1.0 vec/Vec#truncate().".to_owned(),
                    ..RawOccurrence::default()
                },
                RawOccurrence {
                    range: vec![4, 12, 20],
                    symbol: "rust-analyzer cargo alloc 1.0 string/String#truncate().".to_owned(),
                    ..RawOccurrence::default()
                },
            ],
            ..RawDocument::default()
        }],
        external_symbols: Vec::new(),
    };
    let mut bytes = Vec::new();
    raw.encode(&mut bytes).unwrap();
    let scip_idx = decode_scip_bytes(&bytes).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Auto,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit_with_scip(&paths, &opts, Some(&scip_idx)).unwrap();
    assert_eq!(res.exit_code, 0);
    let truncs: Vec<String> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-POST-TRUNCATE-001")
        .map(|s| s.detail)
        .collect();
    assert!(truncs.iter().any(|d| d == "ext_vec.truncate()"));
    assert!(!truncs.iter().any(|d| d == "ext_str.truncate()"));
}

#[test]
fn v61_hygiene_test_only_import_underscore_use_unused_param_and_orphan() {
    use crate::fixtures::write_file;
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let fixtures = [
        (
            "Cargo.toml",
            "[package]\nname = \"v61_hyg_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndep_crate = { path = \"dep_crate\" }\n",
        ),
        (
            "dep_crate/Cargo.toml",
            "[package]\nname=\"dep_crate\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        ),
        ("dep_crate/src/lib.rs", "pub struct ExtNonTrait;\n"),
        (
            "src/types_mod.rs",
            "pub struct NotATrait;\npub trait RealTrait { fn tm(&self, v: i32); }\n",
        ),
        ("src/lex.rs", "pub fn test_helper() {}\n"),
        (
            "src/other.rs",
            "use crate::types_mod::{NotATrait, RealTrait};\npub fn keep_shared() { let _n = NotATrait; }\npub struct S;\nimpl RealTrait for S { fn tm(&self, _ok: i32) {} }\n",
        ),
        (
            "src/lib.rs",
            "pub mod lex;\npub mod other;\npub mod types_mod;\nuse dep_crate as _;\nuse crate::types_mod::NotATrait as _;\nuse crate::types_mod::RealTrait as _;\nuse crate::lex::test_helper;\nfn priv_bad(_unused: i32) {}\npub(crate) fn crate_bad(_unused_c: i32) {}\npub(super) fn sup_bad(_unused_s: i32) {}\npub fn pub_ok(_ok_pub: i32) {}\nuse crate::other::keep_shared;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn uses() { super::test_helper(); super::keep_shared(); }\n}\n",
        ),
        (".agents/orphan.md", "orphan"),
        (".agents/.state/runtime.json", "{}"),
        (".agents/hooks.json", "{}"),
    ];
    for (rel, body) in fixtures {
        write_file(repo.path(), rel, body);
    }
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    let hygs = res.report.hygiene;
    let has = |k: &str, sym: &str| hygs.iter().any(|h| h.kind == k && h.symbol.contains(sym));
    assert!(has("HYG-TEST-ONLY-IMPORT-001", "test_helper"));
    assert!(has("HYG-TEST-ONLY-IMPORT-001", "keep_shared"));
    assert!(has("HYG-DEAD-UNDERSCORE-USE-001", "dep_crate"));
    assert!(has("HYG-DEAD-UNDERSCORE-USE-001", "NotATrait"));
    assert!(!has("HYG-DEAD-UNDERSCORE-USE-001", "RealTrait"));
    assert!(has("HYG-UNUSED-PRIV-PARAM-001", "_unused"));
    assert!(has("HYG-UNUSED-PRIV-PARAM-001", "_unused_c"));
    assert!(has("HYG-UNUSED-PRIV-PARAM-001", "_unused_s"));
    assert!(!has("HYG-UNUSED-PRIV-PARAM-001", "_ok_pub"));
    assert!(!has("HYG-UNUSED-PRIV-PARAM-001", "_ok"));
    assert!(has("HYG-HARNESS-ORPHAN-001", ".agents/orphan.md"));
    assert!(!has(
        "HYG-HARNESS-ORPHAN-001",
        ".agents/.state/runtime.json"
    ));
    assert!(!has("HYG-HARNESS-ORPHAN-001", ".agents/hooks.json"));
}

#[test]
fn v61_hygiene_scip_underscore_use_resolution() {
    use crate::fixtures::write_file;
    use archgate::audit::{
        AuditFormat, AuditOptions, AuditScopeMode, HygieneFinding, run_audit, run_audit_with_scip,
    };
    use archgate::{scip::RawOccurrence, vcs::GitMode, workspace::AgentEnv};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let r = repo.path();
    let dep_toml = "[package]\nname=\"dep_crate\"\nversion=\"0.1.0\"\nedition=\"2024\"\n";
    let root_toml = "[package]\nname=\"v61_hyg_b\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\ndep_crate={path=\"dep_crate\"}\n";
    let dep_lib = "pub struct ExtNonTrait;\npub trait ExtTrait {}\n";
    let root_lib = "use dep_crate::ExtNonTrait as _;\nuse dep_crate::ExtTrait as _;\n";
    write_file(r, "Cargo.toml", root_toml);
    write_file(r, "dep_crate/Cargo.toml", dep_toml);
    write_file(r, "dep_crate/src/lib.rs", dep_lib);
    write_file(r, "src/lib.rs", root_lib);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let has_dead = |hyg: &[HygieneFinding], s: &str| {
        hyg.iter()
            .any(|h| h.kind == "HYG-DEAD-UNDERSCORE-USE-001" && h.symbol.contains(s))
    };
    assert!(!has_dead(
        &run_audit(&paths, &opts).unwrap().report.hygiene,
        "ExtNonTrait"
    ));
    let (occurrences, symbols): (Vec<_>, Vec<_>) =
        [("ExtNonTrait", 0, 15, 26, 49), ("ExtTrait", 1, 15, 23, 53)]
            .into_iter()
            .map(|(n, ln, c0, c1, k)| {
                (
                    RawOccurrence {
                        range: vec![ln, c0, c1],
                        symbol: format!("dep_crate {n}#"),
                        ..RawOccurrence::default()
                    },
                    RawSymbolInformation {
                        symbol: format!("dep_crate {n}#"),
                        kind: k,
                        display_name: n.to_owned(),
                        ..RawSymbolInformation::default()
                    },
                )
            })
            .unzip();
    let raw = RawIndex {
        documents: vec![RawDocument {
            relative_path: "src/lib.rs".to_owned(),
            occurrences,
            symbols,
            ..RawDocument::default()
        }],
        ..RawIndex::default()
    };
    let mut bytes = Vec::new();
    raw.encode(&mut bytes).unwrap();
    let scip_idx = decode_scip_bytes(&bytes).unwrap();
    let with_scip = run_audit_with_scip(
        &paths,
        &AuditOptions {
            scip_mode: ScipMode::Auto,
            ..opts
        },
        Some(&scip_idx),
    )
    .unwrap();
    assert!(has_dead(&with_scip.report.hygiene, "ExtNonTrait"));
    assert!(!has_dead(&with_scip.report.hygiene, "ExtTrait"));
}

#[test]
fn v61_hygiene_baseline_ratchet_and_lexer_matrix_clear() {
    use crate::fixtures::write_file;
    use archgate::audit::{
        AuditBaselineMode, AuditFormat, AuditOptions, AuditScopeMode, run_audit,
    };
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;
    use tempfile::TempDir;

    let lex_base = "pub fn norm(s: &str) -> String { for c in s.chars() { if c == '\\\\' {} } s.replace('\\\\', \"/\") }\n";
    let repo = TempDir::new().unwrap();
    write_file(
        repo.path(),
        "Cargo.toml",
        "[package]\nname = \"v61_hyg_c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(repo.path(), "src/lex.rs", lex_base);
    write_file(
        repo.path(),
        "src/lib.rs",
        "pub mod lex;\nfn priv_bad(_u: i32) {}\n",
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    assert_eq!(res.exit_code, 0);
    assert!(
        res.report
            .signals
            .as_ref()
            .unwrap()
            .iter()
            .any(|s| s.rule_id == "SIG-SECURITY-LEXER-MATRIX-001" && s.file == "src/lex.rs")
    );
    let write_opts = AuditOptions {
        baseline_mode: AuditBaselineMode::Write,
        unlock_config: true,
        agent_env: AgentEnv::new(false),
        ..opts.clone()
    };
    run_audit(&paths, &write_opts).unwrap();
    let diff_opts = AuditOptions {
        baseline_mode: AuditBaselineMode::Diff,
        ..opts.clone()
    };
    let clean = run_audit(&paths, &diff_opts).unwrap();
    assert_eq!(clean.report.status, "ok");
    assert_eq!(clean.report.hygiene.len(), 0);
    assert_eq!(clean.report.signals.unwrap().len(), 0);
    let lex_matrix = format!(
        "{lex_base}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn matrix() {{ for s in [\"\\\\\", \"/\"] {{ for q in [\"\\\"\", \"'\"] {{ let _ = (s, q); }} }} }}\n}}\n"
    );
    write_file(repo.path(), "src/lex.rs", &lex_matrix);
    let fixed = run_audit(&paths, &opts).unwrap();
    assert!(
        !fixed
            .report
            .signals
            .unwrap()
            .iter()
            .any(|s| s.rule_id == "SIG-SECURITY-LEXER-MATRIX-001")
    );
}

#[test]
fn r4_attach_hot_fns_runs_after_baseline_diff_and_truncate() {
    use crate::fixtures::{run_git, write_file};
    use archgate::audit::{AuditBaselineMode, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let gen_old = |n: usize| {
        [1, 2, 3, 4, 5, 6]
            .map(|i| format!("pub fn f_{i}() -> i32 {{\n    {}\n}}\n", n + i))
            .join("")
    };
    let repo = make_temp_crate(
        "r4_hotfn",
        &[("src/lib.rs", "pub mod old_a;\npub mod old_b;\n")],
    );
    let root = repo.path();
    run_git(root, &["init"]);
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "init"]);
    let commit_pair = |a: &str, sa: &str, b: &str, sb: &str, m: &str| {
        write_file(root, a, sa);
        write_file(root, b, sb);
        run_git(root, &["add", "src"]);
        run_git(root, &["commit", "-m", m]);
    };
    for n in 1..=5 {
        let s = gen_old(n);
        commit_pair("src/old_a.rs", &s, "src/old_b.rs", &s, &format!("o{n}"));
    }
    let paths = WorkspacePaths::new(root, None).unwrap();
    let base = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::On,
        ..AuditOptions::default()
    };
    let write_opts = AuditOptions {
        baseline_mode: AuditBaselineMode::Write,
        unlock_config: true,
        agent_env: AgentEnv::new(false),
        ..base.clone()
    };
    run_audit(&paths, &write_opts).unwrap();
    let new_lib = "pub mod old_a;\npub mod old_b;\npub mod new_a;\npub mod new_b;\n";
    write_file(root, "src/lib.rs", new_lib);
    for n in 1..=3 {
        let sa = format!("pub fn hot_na() -> i32 {{\n    {n}\n}}\n");
        let sb = format!("pub fn hot_nb() -> i32 {{\n    {n}\n}}\n");
        commit_pair("src/new_a.rs", &sa, "src/new_b.rs", &sb, &format!("n{n}"));
    }
    let diff = run_audit(
        &paths,
        &AuditOptions {
            baseline_mode: AuditBaselineMode::Diff,
            agent_env: AgentEnv::new(true),
            ..base
        },
    )
    .unwrap();
    let new_pair = diff
        .report
        .shotgun
        .iter()
        .find(|f| f.files.iter().any(|p| p == "src/new_a.rs"))
        .unwrap();
    assert!(
        !diff
            .report
            .shotgun
            .iter()
            .any(|f| f.files.iter().any(|p| p == "src/old_a.rs"))
    );
    assert!(
        new_pair
            .hot_fns
            .iter()
            .any(|h| h.function.starts_with("hot_"))
    );
}

#[test]
fn r4_mod_index_ignores_inline_call_scope_and_resolves_renamed_use() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let a_src = concat!(
        "use crate::b::make_vec as mv;\n",
        "fn helper() -> String { String::from(\"ab\") }\n",
        "pub fn use_local() {\n",
        "    let _ = crate::b::helper();\n",
        "    let mut s = helper();\n",
        "    s.truncate(1);\n",
        "}\n",
        "pub fn use_alias() {\n",
        "    let mut v = mv();\n",
        "    v.truncate(1);\n",
        "}\n",
    );
    let b_src = "pub fn helper() -> Vec<i32> { vec![1, 2] }\npub fn make_vec() -> Vec<i32> { vec![3, 4] }\n";
    let repo = make_temp_crate(
        "r4_mod_idx",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\n"),
            ("src/a.rs", a_src),
            ("src/b.rs", b_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs: Vec<_> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-POST-TRUNCATE-001" && s.file == "src/a.rs")
        .collect();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].line, 10);
}

#[test]
fn r4_call_triangle_skips_conditional_early_return_delegate() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let src = concat!(
        "fn shared_helper(z: i32) -> i32 { z + 1 }\n",
        "fn delegate_b(z: i32) -> i32 { shared_helper(z) }\n",
        "pub fn entry(fast: bool, z: i32) -> i32 {\n",
        "    if fast { return delegate_b(z); }\n",
        "    shared_helper(z)\n",
        "}\n",
    );
    let repo = make_temp_crate("r4_tri_cond", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(
        !res.report
            .signals
            .unwrap()
            .iter()
            .any(|s| s.rule_id == "SIG-CALL-TRIANGLE-001")
    );
}

#[test]
fn r4_test_only_import_dedup_pub_use_and_trait_reimport() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let lib = concat!(
        "pub mod sub;\n",
        "use std::fmt::Write;\n",
        "pub fn prod_fn(s: &mut String) {\n",
        "    let _ = write!(s, \"ok\");\n",
        "}\n",
        "use std::collections::BTreeSet;\n",
        "pub use sub::Api;\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    use std::fmt::Write;\n",
        "    #[test]\n",
        "    fn t() {\n",
        "        let _s: super::BTreeSet<i32> = super::BTreeSet::new();\n",
        "        let mut b = String::new();\n",
        "        let _ = write!(&mut b, \"x\");\n",
        "    }\n",
        "}\n",
    );
    let repo = make_temp_crate(
        "r4_imp_hyg",
        &[("src/lib.rs", lib), ("src/sub.rs", "pub struct Api;\n")],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let hygs: Vec<_> = res
        .report
        .hygiene
        .into_iter()
        .filter(|h| h.kind == "HYG-TEST-ONLY-IMPORT-001")
        .collect();
    assert_eq!(hygs.iter().filter(|h| h.symbol == "BTreeSet").count(), 1);
    assert_eq!(hygs.iter().filter(|h| h.symbol == "Api").count(), 0);
    assert_eq!(hygs.iter().filter(|h| h.symbol == "Write").count(), 0);
}

#[test]
fn r4_scip_lookup_cross_doc_arg_isolation_and_field_leaf() {
    use archgate::scip::{RawOccurrence, ScipSymbolLookup, ScipTruncateType};

    let sym = |key: &str, name: &str, kind: i32, sig: &str| RawSymbolInformation {
        symbol: key.to_owned(),
        kind,
        display_name: name.to_owned(),
        signature_documentation: Some(Box::new(RawDocument {
            text: sig.to_owned(),
            ..RawDocument::default()
        })),
        ..RawSymbolInformation::default()
    };
    let occ = |ln: i32, c0: i32, c1: i32, key: &str| RawOccurrence {
        range: vec![ln, c0, c1],
        symbol: key.to_owned(),
        ..RawOccurrence::default()
    };
    let raw = RawIndex {
        documents: vec![
            RawDocument {
                relative_path: "src/a.rs".to_owned(),
                occurrences: vec![
                    occ(1, 4, 14, "c def/CrossTrait#"),
                    occ(9, 17, 20, "c def/cfg."),
                    occ(9, 4, 7, "c def/buf."),
                    occ(11, 9, 14, "c def/Foo#items."),
                ],
                ..RawDocument::default()
            },
            RawDocument {
                relative_path: "src/defs.rs".to_owned(),
                symbols: vec![
                    sym(
                        "c def/CrossTrait#",
                        "CrossTrait",
                        53,
                        "pub trait CrossTrait",
                    ),
                    sym("c def/cfg.", "cfg", 0, "let cfg: Vec<u8>"),
                    sym("c def/buf.", "buf", 0, "let buf: String"),
                    sym("c def/Foo#items.", "items", 0, "items: Vec<u8>"),
                ],
                ..RawDocument::default()
            },
        ],
        ..RawIndex::default()
    };
    let mut bytes = Vec::new();
    raw.encode(&mut bytes).unwrap();
    let idx = decode_scip_bytes(&bytes).unwrap();
    let lookup = ScipSymbolLookup::new(&idx);
    assert_eq!(
        lookup.classify_use_target_is_trait("src/a.rs", 2, "CrossTrait"),
        Some(true)
    );
    assert_eq!(
        lookup.resolve_truncate_receiver("src/a.rs", 10, Some("buf"), Some(8)),
        ScipTruncateType::String
    );
    assert_eq!(
        lookup.resolve_truncate_receiver("src/a.rs", 10, None, Some(8)),
        ScipTruncateType::String
    );
    assert_eq!(
        lookup.resolve_truncate_receiver("src/a.rs", 12, Some("self.items"), Some(15)),
        ScipTruncateType::Vec
    );
}

#[test]
fn r4_cmd_swallow_flags_return_ok_none_in_early_and_else() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let src = concat!(
        "struct St; impl St { fn success(&self) -> bool { true } }\n",
        "struct Out { status: St }\n",
        "pub fn f_early(out: Out) -> Result<Option<i32>, &'static str> {\n",
        "    if out.status.success() { return Ok(Some(1)); }\n",
        "    return Ok(None);\n",
        "}\n",
        "pub fn f_else(out: Out) -> Result<Option<i32>, &'static str> {\n",
        "    if out.status.success() { Ok(Some(1)) } else { return Ok(None); }\n",
        "}\n",
        "pub fn f_err(out: Out) -> Result<Option<i32>, &'static str> {\n",
        "    if out.status.success() { return Ok(Some(1)); }\n",
        "    return Err(\"fail\");\n",
        "}\n",
    );
    let repo = make_temp_crate("r4_cmd_ret", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let lines: Vec<usize> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-CMD-SWALLOW-001")
        .map(|s| s.line)
        .collect();
    assert_eq!(lines, vec![4, 8]);
}

#[test]
fn r4_post_truncate_stmt_expr_reads_and_mut_method_exclusions() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let src = concat!(
        "fn write_full_log(_v: &[i32]) -> Result<(), ()> { Ok(()) }\n",
        "pub fn f_log(max: usize) -> Result<(), ()> {\n",
        "    let mut items = vec![1, 2];\n",
        "    write_full_log(&items)?;\n",
        "    items.truncate(max);\n",
        "    Ok(())\n",
        "}\n",
        "pub fn f_cond(max: usize) {\n",
        "    let mut items = vec![1, 2];\n",
        "    if items.is_empty() { return; }\n",
        "    items.truncate(max);\n",
        "}\n",
        "pub fn f_push(item: i32, max: usize) {\n",
        "    let mut outcomes = vec![1, 2];\n",
        "    let _ = outcomes.push(item);\n",
        "    outcomes.truncate(max);\n",
        "}\n",
    );
    let repo = make_temp_crate("r4_trunc_flow", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let lines: Vec<usize> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-POST-TRUNCATE-001")
        .map(|s| s.line)
        .collect();
    assert_eq!(lines, vec![16]);
}

#[test]
fn r4_security_lexer_matrix_scoping_no_cross_mod_or_cross_crate_leak() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let norm = "pub fn parse(s: &str) -> String { for c in s.chars() { if c == '\\\\' {} } s.replace('\\\\', \"/\") }\n";
    let test_file = concat!(
        "use r4_lex::{boundary, guard};\n",
        "#[test]\n",
        "fn matrix() {\n",
        "    for sep in [\"\\\\\", \"/\"] {\n",
        "        for q in [\"\\\"\", \"'\"] { let _ = (guard::parse(sep), q); }\n",
        "    }\n",
        "}\n",
        "#[test]\n",
        "fn plain() {\n",
        "    let _ = boundary::parse(\"a\");\n",
        "}\n",
    );
    let repo = make_temp_crate(
        "r4_lex",
        &[
            ("src/lib.rs", "pub mod boundary;\npub mod guard;\n"),
            ("src/boundary.rs", norm),
            ("src/guard.rs", norm),
            ("tests/matrix.rs", test_file),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let files: Vec<String> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-SECURITY-LEXER-MATRIX-001")
        .map(|s| s.file)
        .collect();
    assert_eq!(files, vec!["src/boundary.rs".to_owned()]);
}

#[test]
fn v63_hygiene_exempts_project_skills_and_non_harness_repos() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let with_harness = make_temp_crate(
        "v63_skills_ok",
        &[
            ("src/lib.rs", "pub fn ok() {}\n"),
            (".agents/hooks.json", "{}"),
            (".agents/skills/custom-skill/SKILL.md", "# custom skill"),
            (".agents/orphan.md", "orphan"),
        ],
    );
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        scip_mode: ScipMode::Off,
        git_mode: GitMode::Off,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res_a = run_audit(
        &WorkspacePaths::new(with_harness.path(), None).unwrap(),
        &opts,
    )
    .unwrap();
    let orphans_a: Vec<String> = res_a
        .report
        .hygiene
        .into_iter()
        .filter(|h| h.kind == "HYG-HARNESS-ORPHAN-001")
        .map(|h| h.file)
        .collect();
    assert_eq!(orphans_a, vec![".agents/orphan.md".to_owned()]);

    let without_harness = make_temp_crate(
        "v63_non_harness",
        &[
            ("src/lib.rs", "pub fn ok() {}\n"),
            (".agents/skills/custom-skill/SKILL.md", "# custom"),
            (".agents/custom.md", "project note"),
        ],
    );
    let res_b = run_audit(
        &WorkspacePaths::new(without_harness.path(), None).unwrap(),
        &opts,
    )
    .unwrap();
    assert!(
        !res_b
            .report
            .hygiene
            .iter()
            .any(|h| h.kind == "HYG-HARNESS-ORPHAN-001")
    );
}

#[test]
fn v64_cfg_sibling_unused_param_precision() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    let src = concat!(
        "#[cfg(target_arch = \"wasm32\")]\n",
        "fn load_svg(_svg_bytes: &[u8], _svg_dpi: f32) -> usize { 0 }\n",
        "#[cfg(not(target_arch = \"wasm32\"))]\n",
        "fn load_svg(svg_bytes: &[u8], svg_dpi: f32) -> usize { svg_bytes.len() + svg_dpi as usize }\n",
        "#[cfg(target_arch = \"wasm32\")]\n",
        "fn load_media(_media_bytes: &[u8], _media_tag: u32) -> usize { 0 }\n",
        "#[cfg(not(target_arch = \"wasm32\"))]\n",
        "fn load_media(media_bytes: &[u8], media_tag: u32, scale: usize) -> usize { media_bytes.len() + media_tag as usize + scale }\n",
        "#[cfg(target_arch = \"wasm32\")]\n",
        "fn orphan_stub(_orphan_x: i32) -> i32 { 0 }\n",
        "#[cfg(target_arch = \"wasm32\")]\n",
        "fn both_dead(_both_dead_y: i32) -> i32 { 0 }\n",
        "#[cfg(not(target_arch = \"wasm32\"))]\n",
        "fn both_dead(_both_dead_y: i32) -> i32 { 1 }\n",
    );
    let tmp = make_temp_crate("cfg_sibling_unused", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        max_hygiene: 50,
        scip_mode: ScipMode::Off,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    let unused: Vec<String> = res
        .report
        .hygiene
        .iter()
        .filter(|h| h.kind == "HYG-UNUSED-PRIV-PARAM-001")
        .map(|h| serde_json::to_string(h).unwrap())
        .collect();
    assert!(
        !unused.iter().any(|s| s.contains("load_svg")
            || s.contains("svg_")
            || s.contains("load_media")
            || s.contains("media_")),
        "unexpected wasm32 sibling FPs: {unused:?}"
    );
    assert!(
        unused
            .iter()
            .any(|s| s.contains("orphan_stub") || s.contains("_orphan_x")),
        "orphan_stub missing: {unused:?}"
    );
    assert!(
        unused
            .iter()
            .any(|s| s.contains("both_dead") || s.contains("_both_dead_y")),
        "both_dead missing: {unused:?}"
    );
}

#[test]
fn v64_call_triangle_mutation_flow_precision() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    let src = concat!(
        "pub struct Parser { pos: usize }\nimpl Parser {\n",
        "    pub fn rest(&self) -> usize { self.pos }\n",
        "    pub fn skip_ws(&mut self) -> usize {\n        self.pos += 1;\n        self.rest()\n    }\n",
        "    pub fn parse(&mut self) -> usize {\n        let a = self.rest();\n        let b = self.skip_ws();\n        a + b\n    }\n",
        "    pub fn h_pure(&self) -> usize { self.pos + 1 }\n",
        "    pub fn b_pure(&self) -> usize { self.h_pure() + 2 }\n",
        "    pub fn a_pure_triangle(&self) -> usize {\n        let x = self.b_pure();\n        let y = self.h_pure();\n        x + y\n    }\n",
        "    pub fn bad_mut_after(&mut self) -> usize {\n        let h = self.h_pure();\n        self.pos += 1;\n        h\n    }\n",
        "    pub fn a_bad_mut_delegate(&mut self) -> usize {\n        let x = self.h_pure();\n        let y = self.bad_mut_after();\n        x + y\n    }\n}\n",
        "pub fn count_rects(r: &[i32]) -> usize { r.len() }\n",
        "pub fn merge_rects(r: &mut Vec<i32>) -> usize {\n    r.sort();\n    count_rects(r)\n}\n",
        "pub fn process_damage(r: &mut Vec<i32>) -> usize {\n    let a = merge_rects(r);\n    let b = count_rects(r);\n    a + b\n}\n",
    );
    let tmp = make_temp_crate("triangle_mut_flow", &[("src/lib.rs", src)]);
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        max_hygiene: 50,
        scip_mode: ScipMode::Off,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    let json = serde_json::to_value(&res.report).unwrap();
    let triangles: Vec<String> = json["signals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["rule_id"].as_str() == Some("SIG-CALL-TRIANGLE-001"))
        .map(ToString::to_string)
        .collect();
    assert!(
        !triangles
            .iter()
            .any(|s| s.contains("parse") || s.contains("process_damage")),
        "mutated transitions wrongly flagged: {triangles:?}"
    );
    assert!(
        triangles.iter().any(|s| s.contains("a_pure_triangle")),
        "{triangles:?}"
    );
    assert!(
        triangles.iter().any(|s| s.contains("a_bad_mut_delegate")),
        "{triangles:?}"
    );
}

#[test]
fn v64_post_truncate_structural_checkpoint_precision() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    let lib_src = concat!(
        "pub mod bad;\npub mod pool;\npub enum Op { Push, Pop }\n",
        "pub fn rollback_direct(mut out: Vec<i32>, x: i32) -> Vec<i32> {\n",
        "    let start = out.len();\n    out.push(x);\n    if x < 0 { out.truncate(start); }\n    out\n}\n",
        "pub fn filter_layers(ops: &[Op], out: &mut Vec<i32>) {\n",
        "    let mut stack: Vec<(usize, bool)> = Vec::new();\n",
        "    for op in ops {\n        match op {\n",
        "            Op::Push => stack.push((out.len(), false)),\n",
        "            Op::Pop => if let Some((start, keep)) = stack.pop() {\n                if !keep { out.truncate(start); }\n            },\n",
        "        }\n    }\n}\n",
    );
    let bad_src = concat!(
        "pub fn bad_sub(mut out: Vec<i32>, x: i32) -> Vec<i32> {\n",
        "    let start = out.len();\n    out.push(x);\n    if start > 0 { out.truncate(start - 1); }\n    out\n}\n",
    );
    let pool_src = "pub fn cap_pool(layer_pool: &mut Vec<i32>) { layer_pool.truncate(4); }\n";
    let tmp = make_temp_crate(
        "post_truncate_1b",
        &[
            ("src/lib.rs", lib_src),
            ("src/bad.rs", bad_src),
            ("src/pool.rs", pool_src),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        max_hygiene: 50,
        scip_mode: ScipMode::Off,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let res = run_audit(&paths, &opts).unwrap();
    let truncs: Vec<String> = serde_json::to_value(&res.report).unwrap()["signals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["rule_id"].as_str() == Some("SIG-POST-TRUNCATE-001"))
        .map(ToString::to_string)
        .collect();
    assert!(
        !truncs.iter().any(|s| s.contains("src/lib.rs")),
        "{truncs:?}"
    );
    assert!(
        truncs.iter().any(|s| s.contains("src/bad.rs")),
        "{truncs:?}"
    );
    assert!(
        truncs.iter().any(|s| s.contains("src/pool.rs")),
        "{truncs:?}"
    );
}

#[test]
fn v64_post_truncate_audit_waiver_and_vet_alignment() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    let bad_src = concat!(
        "pub fn bad_sub(mut out: Vec<i32>, x: i32) -> Vec<i32> {\n",
        "    let start = out.len();\n    out.push(x);\n    if start > 0 { out.truncate(start - 1); }\n    out\n}\n",
    );
    let pool_src = "pub fn cap_pool(layer_pool: &mut Vec<i32>) { layer_pool.truncate(4); }\n";
    let tmp = make_temp_crate(
        "post_truncate_waiver",
        &[
            ("src/lib.rs", "pub mod bad;\npub mod pool;\n"),
            ("src/bad.rs", bad_src),
            ("src/pool.rs", pool_src),
            (
                "boundaries.toml",
                concat!(
                    "[[zones]]\nname = \"core\"\nprofile = \"application\"\nmodules = [\"bad\", \"pool\"]\n",
                    "[[waivers]]\nid = \"w_pool_cap\"\nrule = \"SIG-POST-TRUNCATE-001\"\n",
                    "scope = \"src/pool.rs\"\nreason = \"bounded layer pool cap\"\nexpires = \"2099-01-01\"\n",
                ),
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        max_hygiene: 50,
        scip_mode: ScipMode::Off,
        git_mode: archgate::vcs::GitMode::Off,
        agent_env: archgate::workspace::AgentEnv::new(true),
        ..AuditOptions::default()
    };
    let waived = run_audit(&paths, &opts).unwrap();
    let truncs: Vec<String> = serde_json::to_value(&waived.report).unwrap()["signals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["rule_id"].as_str() == Some("SIG-POST-TRUNCATE-001"))
        .map(ToString::to_string)
        .collect();
    assert!(
        !truncs.iter().any(|s| s.contains("src/pool.rs")),
        "{truncs:?}"
    );
    assert!(
        truncs.iter().any(|s| s.contains("src/bad.rs")),
        "{truncs:?}"
    );
    let vet = archgate::audit::vet::run_vet(
        &paths,
        &archgate::audit::vet::VetOptions {
            git_mode: archgate::vcs::GitMode::Off,
            today_ymd: Some((2026, 1, 1)),
            ..archgate::audit::vet::VetOptions::default()
        },
    )
    .unwrap();
    assert!(
        !vet.waiver_findings
            .iter()
            .any(|w| w.rule_id == "VET-WAIVER-UNUSED"),
        "unexpected VET-WAIVER-UNUSED: {:?}",
        vet.waiver_findings
    );
}

#[test]
fn v67_lexer_matrix_scoped_to_single_function() {
    use archgate::audit::{AuditFormat, AuditOptions, AuditScopeMode, run_audit};
    use archgate::vcs::GitMode;
    use archgate::workspace::AgentEnv;

    let split_src = concat!(
        "pub fn path_uri(raw: &str) -> String { raw.replace('\\\\', \"/\") }\n",
        "pub fn parse_json_str(s: &str) -> String {\n",
        "    let mut out = String::new();\n",
        "    for ch in s.chars() { if ch == '\\\\' { out.push(ch); } }\n",
        "    out\n",
        "}\n",
    );
    let combined_src = "pub fn norm_path(s: &str) -> String { for c in s.chars() { if c == '\\\\' {} } s.replace('\\\\', \"/\") }\n";
    let repo = make_temp_crate(
        "v67_lex_scope",
        &[
            ("src/lib.rs", "pub mod split;\npub mod combined;\n"),
            ("src/split.rs", split_src),
            ("src/combined.rs", combined_src),
        ],
    );
    let paths = WorkspacePaths::new(repo.path(), None).unwrap();
    let res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::new(true),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let files: Vec<String> = res
        .report
        .signals
        .unwrap()
        .into_iter()
        .filter(|s| s.rule_id == "SIG-SECURITY-LEXER-MATRIX-001")
        .map(|s| s.file)
        .collect();
    assert_eq!(files, vec!["src/combined.rs".to_owned()]);
}
