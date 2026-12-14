use std::collections::BTreeMap;

use prost::Message;

use archgate::scip::proto::{RawDocument, RawIndex, RawSymbolInformation};
use archgate::scip::{
    ReceiverAccess, ScipError, ScipMode, ScipNetworkMode, ScipRunOptions, ScipStatus,
    ScipSymbolKey, ScipToolStrictness, decode_scip_bytes, parse_receiver_access,
    probe_rust_analyzer, run_rust_analyzer_scip,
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
