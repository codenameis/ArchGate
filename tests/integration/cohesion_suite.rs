use std::collections::BTreeSet;

use archgate::cohesion::{CohesionFinding, WritePartitionPattern, analyze_cohesion};
use archgate::graph::analyze_workspace;
use archgate::scip::proto::{RawDocument, RawIndex, RawOccurrence, RawSymbolInformation};
use archgate::scip::{ScipIndex, decode_scip_bytes};
use archgate::workspace::WorkspacePaths;
use prost::Message;

use crate::fixtures::make_temp_crate;

#[test]
fn coh001_detects_split_and_borrow_fields_patterns_and_skips_safe_structs() {
    let borrow_src = "pub struct Logger;\nimpl Logger { pub fn info(&self) {} }\npub struct Svc {\n    logger: Logger,\n    orders: Vec<i32>,\n    metrics: u64,\n}\nimpl Svc {\n    pub fn push_order(&mut self, id: i32) { self.logger.info(); self.orders.push(id); }\n}\nimpl Svc {\n    pub fn bump_metric(&mut self) { self.logger.info(); self.metrics += 1; }\n}\n";
    let split_src = "pub struct SplitPair { a: Vec<i32>, b: Vec<i32> }\nimpl SplitPair {\n    pub fn add_a(&mut self, v: i32) { self.a.push(v); }\n    pub fn add_b(&mut self, v: i32) { self.b.push(v); }\n}\n";
    let safe_src = "pub struct Setter { a: i32, b: i32 }\nimpl Setter {\n    pub fn set_a(&mut self, v: i32) { self.a = v; }\n    pub fn set_b(&mut self, v: i32) { self.b = v; }\n    pub fn with_a(mut self, v: i32) -> Self { self.a = v; self }\n}\npub struct PublicDto { pub x: Vec<i32>, pub y: u64 }\n";
    let tmp = make_temp_crate(
        "coh001_demo",
        &[
            (
                "src/lib.rs",
                "pub mod borrow_svc;\npub mod split_svc;\npub mod safe_types;\n",
            ),
            ("src/borrow_svc.rs", borrow_src),
            ("src/split_svc.rs", split_src),
            ("src/safe_types.rs", safe_src),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();

    let fallback = analyze_cohesion(tmp.path(), &graph, None, None);
    assert_eq!(fallback.findings.len(), 2);
    assert!(matches!(
        &fallback.findings[0],
        CohesionFinding::WritePartition(f)
            if f.struct_name == "Svc"
                && f.shared_readonly == vec!["logger"]
                && f.pattern == WritePartitionPattern::ExtractSubstructBorrowFields
    ));
    assert!(matches!(
        &fallback.findings[1],
        CohesionFinding::WritePartition(f)
            if f.struct_name == "SplitPair"
                && f.shared_readonly.is_empty()
                && f.pattern == WritePartitionPattern::SplitIndependentStructs
    ));

    let scip = build_scip(vec![raw_doc(
        "src/borrow_svc.rs",
        vec![
            ref_occ(8, "demo/Logger#info()."),
            ref_occ(11, "demo/Logger#info()."),
        ],
        vec![sig_sym("demo/Logger#info().", "info", "fn info(&self)")],
    )]);
    let with_scip = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);
    assert!(with_scip.findings.iter().any(|f| matches!(
        f,
        CohesionFinding::WritePartition(c)
            if c.struct_name == "Svc" && c.pattern == WritePartitionPattern::ExtractSubstructBorrowFields
    )));
}

#[test]
fn coh002_requires_scip_flags_two_islands_and_skips_dto_traits_and_pipeline() {
    let islands_bad = "pub struct Alpha { a: i32 }\npub fn a1() -> i32 { Alpha { a: 1 }.a }\npub fn a2() -> i32 { a1() }\npub struct Beta { b: i32 }\npub fn b1() -> i32 { Beta { b: 2 }.b }\npub fn b2() -> i32 { b1() }\n";
    let safe_dto = "pub struct Dto { pub id: i32 }\nimpl std::fmt::Display for Dto {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, \"{}\", self.id) }\n}\n";
    let safe_unit = "struct UnitVisitor;\nconst TABLE: [i32; 2] = [1, 2];\npub fn t1() -> i32 { TABLE[0] }\npub fn t2() -> i32 { TABLE[1] }\n";
    let safe_pipe = "pub struct Tok { raw: i32 }\npub fn tokenize(x: i32) -> Tok { Tok { raw: x } }\npub fn parse(t: Tok) -> i32 { t.raw }\n";
    let tmp = make_temp_crate(
        "coh002_demo",
        &[
            (
                "src/lib.rs",
                "pub mod islands_bad;\npub mod safe_dto;\npub mod safe_unit;\npub mod safe_pipe;\n",
            ),
            ("src/islands_bad.rs", islands_bad),
            ("src/safe_dto.rs", safe_dto),
            ("src/safe_unit.rs", safe_unit),
            ("src/safe_pipe.rs", safe_pipe),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    assert_eq!(
        analyze_cohesion(tmp.path(), &graph, None, None).findings,
        Vec::new()
    );

    let scip = build_scip(vec![
        raw_doc(
            "src/islands_bad.rs",
            vec![
                def_occ(0, "Alpha#"),
                def_occ(0, "Alpha#a."),
                def_occ(1, "a1()."),
                ref_occ_with_enclosing(1, "Alpha#", 1),
                def_occ(2, "a2()."),
                ref_occ_with_enclosing(2, "a1().", 2),
                def_occ(3, "Beta#"),
                def_occ(3, "Beta#b."),
                def_occ(4, "b1()."),
                ref_occ_with_enclosing(4, "Beta#", 4),
                def_occ(5, "b2()."),
                ref_occ_with_enclosing(5, "b1().", 5),
            ],
            vec![
                enc_sym("Alpha#", "Alpha", ""),
                enc_sym("Alpha#a.", "a", "Alpha#"),
                simple_sym("a1().", "a1"),
                simple_sym("a2().", "a2"),
                enc_sym("Beta#", "Beta", ""),
                enc_sym("Beta#b.", "b", "Beta#"),
                simple_sym("b1().", "b1"),
                simple_sym("b2().", "b2"),
            ],
        ),
        raw_doc(
            "src/safe_pipe.rs",
            vec![
                def_occ(0, "Tok#"),
                def_occ(0, "Tok#raw."),
                def_occ(1, "tokenize()."),
                ref_occ_with_enclosing(1, "Tok#", 1),
                def_occ(2, "parse()."),
                ref_occ_with_enclosing(2, "Tok#", 2),
                ref_occ_with_enclosing(2, "Tok#raw.", 2),
            ],
            vec![
                enc_sym("Tok#", "Tok", ""),
                enc_sym("Tok#raw.", "raw", "Tok#"),
                simple_sym("tokenize().", "tokenize"),
                simple_sym("parse().", "parse"),
            ],
        ),
    ]);
    let rep = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);
    let coh002: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id() == "COH-002")
        .collect();
    assert_eq!(coh002.len(), 1);
    assert_eq!(coh002[0].primary_file(), "src/islands_bad.rs");
}

#[test]
fn coh003_and_visibility_leak_enforce_prod_consumers_cfg_and_test_only() {
    let provider_src = "pub struct Boxed {\n    pub(crate) secret_val: i32,\n}\npub(crate) fn mut_helper(b: &mut Boxed) { b.secret_val += 1; }\npub(crate) fn test_only_helper(b: &mut Boxed) { b.secret_val = 0; }\npub(crate) fn cfg_extra_helper(b: &mut Boxed) { b.secret_val = 9; }\npub fn zone_api() {}\n";
    let tmp = make_temp_crate(
        "coh003_demo",
        &[
            (
                "src/lib.rs",
                "pub mod provider;\npub mod prod_consumer;\npub mod extra_consumer;\n",
            ),
            ("src/provider.rs", provider_src),
            (
                "src/prod_consumer.rs",
                "use crate::provider::{Boxed, mut_helper, zone_api};\npub fn run(b: &mut Boxed) { mut_helper(b); b.secret_val += 1; zone_api(); }\n",
            ),
            (
                "src/extra_consumer.rs",
                "#[cfg(feature = \"extra\")]\npub fn extra_call(b: &mut crate::provider::Boxed) { crate::provider::cfg_extra_helper(b); }\n",
            ),
            (
                "tests/use_helper.rs",
                "#[test] fn t() { let mut b = coh003_demo::provider::Boxed { secret_val: 1 }; coh003_demo::provider::test_only_helper(&mut b); assert_eq!(b.secret_val, 0); }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();

    let defs = [
        (1, "p/Boxed#secret_val.", "secret_val"),
        (3, "p/mut_helper().", "mut_helper"),
        (4, "p/test_only_helper().", "test_only_helper"),
        (5, "p/cfg_extra_helper().", "cfg_extra_helper"),
        (6, "p/zone_api().", "zone_api"),
    ];
    let scip = build_scip(vec![
        raw_doc(
            "src/provider.rs",
            defs.iter().map(|(l, s, _)| def_occ(*l, s)).collect(),
            defs.iter().map(|(_, s, n)| simple_sym(s, n)).collect(),
        ),
        raw_doc(
            "src/prod_consumer.rs",
            ["p/mut_helper().", "p/Boxed#secret_val.", "p/zone_api()."]
                .into_iter()
                .map(|s| ref_occ(1, s))
                .collect(),
            Vec::new(),
        ),
        raw_doc(
            "tests/use_helper.rs",
            vec![ref_occ(0, "p/test_only_helper().")],
            Vec::new(),
        ),
    ]);
    let rep = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);

    let coh003_syms: BTreeSet<String> = rep
        .findings
        .iter()
        .filter_map(|f| match f {
            CohesionFinding::RestrictedCoupling(c) => {
                assert_eq!(c.sole_consumer, "src/prod_consumer.rs");
                Some(c.symbol.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        coh003_syms,
        BTreeSet::from(["secret_val".to_owned(), "mut_helper".to_owned()])
    );
    assert!(
        rep.visibility_leaks
            .iter()
            .any(|l| l.symbol == "test_only_helper" && l.test_only)
    );
    assert!(
        !rep.visibility_leaks
            .iter()
            .any(|l| l.symbol == "cfg_extra_helper")
    );
}

#[test]
fn coh004_flags_four_scattered_cfg_features_and_allows_three() {
    let four_src = "#[cfg(feature = \"gpu\")] pub fn g1() {}\n#[cfg(feature = \"gpu\")] pub fn g2() {}\n#[cfg(feature = \"gpu\")] pub fn g3() {}\n#[cfg(feature = \"gpu\")] pub fn g4() {}\n";
    let three_src = "#[cfg(feature = \"gpu\")] pub fn k1() {}\n#[cfg(feature = \"gpu\")] pub fn k2() {}\n#[cfg(feature = \"gpu\")] pub fn k3() {}\n";
    let tmp = make_temp_crate(
        "coh004_demo",
        &[
            ("src/lib.rs", "pub mod four;\npub mod three;\n"),
            ("src/four.rs", four_src),
            ("src/three.rs", three_src),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let rep = analyze_cohesion(tmp.path(), &graph, None, None);
    assert_eq!(rep.findings.len(), 1);
    assert!(matches!(
        &rep.findings[0],
        CohesionFinding::CfgScattering(f) if f.file == "src/four.rs" && f.count == 4
    ));
}

#[test]
fn coh002_and_coh003_filter_locals_and_allow_sibling_splits() {
    let part_a = "pub struct ItemA { pub(super) val: i32 }\npub(super) fn touch_a(x: &mut ItemA) { x.val += 1; }\npub(super) fn dead_internal() {}\n";
    let part_b =
        "use super::part_a::{ItemA, touch_a};\npub fn run(x: &mut ItemA) { touch_a(x); }\n";
    let tmp = make_temp_crate(
        "coh_locals_siblings",
        &[
            ("src/lib.rs", "pub mod comp;\n"),
            ("src/comp.rs", "pub mod part_a;\npub mod part_b;\n"),
            ("src/comp/part_a.rs", part_a),
            ("src/comp/part_b.rs", part_b),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let scip = build_scip(vec![
        raw_doc(
            "src/comp/part_a.rs",
            vec![
                def_occ(0, "comp/ItemA#"),
                def_occ(0, "comp/ItemA#val."),
                def_occ(1, "comp/touch_a()."),
                def_occ(1, "local 0"),
                def_occ(1, "local 1"),
                def_occ(2, "comp/dead_internal()."),
            ],
            vec![
                simple_sym("comp/ItemA#", "ItemA"),
                enc_sym("comp/ItemA#val.", "val", "comp/ItemA#"),
                simple_sym("comp/touch_a().", "touch_a"),
                simple_sym("local 0", "self"),
                simple_sym("local 1", "ch"),
                simple_sym("comp/dead_internal().", "dead_internal"),
            ],
        ),
        raw_doc(
            "src/comp/part_b.rs",
            vec![ref_occ(1, "comp/touch_a()."), ref_occ(1, "comp/ItemA#val.")],
            Vec::new(),
        ),
    ]);
    let rep = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);
    assert_eq!(rep.findings, Vec::new());
    assert!(
        rep.visibility_leaks
            .iter()
            .any(|l| l.file == "src/comp/part_a.rs" && l.symbol == "dead_internal" && !l.test_only)
    );
}

fn raw_doc(
    relative_path: &str,
    occurrences: Vec<RawOccurrence>,
    symbols: Vec<RawSymbolInformation>,
) -> RawDocument {
    RawDocument {
        language: "rust".to_owned(),
        relative_path: relative_path.to_owned(),
        occurrences,
        symbols,
        text: String::new(),
        position_encoding: 0,
    }
}

fn build_scip(documents: Vec<RawDocument>) -> ScipIndex {
    let raw = RawIndex {
        metadata: None,
        documents,
        external_symbols: Vec::new(),
    };
    decode_scip_bytes(&raw.encode_to_vec()).unwrap()
}

fn def_occ(line0: i32, sym: &str) -> RawOccurrence {
    RawOccurrence {
        range: vec![line0, 0, 1],
        symbol: sym.to_owned(),
        symbol_roles: 1,
        enclosing_range: Vec::new(),
    }
}

fn ref_occ(line0: i32, sym: &str) -> RawOccurrence {
    RawOccurrence {
        range: vec![line0, 0, 1],
        symbol: sym.to_owned(),
        symbol_roles: 0,
        enclosing_range: Vec::new(),
    }
}

fn ref_occ_with_enclosing(line0: i32, sym: &str, enc_line0: i32) -> RawOccurrence {
    RawOccurrence {
        range: vec![line0, 0, 1],
        symbol: sym.to_owned(),
        symbol_roles: 0,
        enclosing_range: vec![enc_line0, 0, enc_line0, 10],
    }
}

fn simple_sym(sym: &str, display_name: &str) -> RawSymbolInformation {
    RawSymbolInformation {
        symbol: sym.to_owned(),
        documentation: Vec::new(),
        relationships: Vec::new(),
        kind: 0,
        display_name: display_name.to_owned(),
        signature_documentation: None,
        enclosing_symbol: String::new(),
    }
}

fn enc_sym(sym: &str, display_name: &str, enc: &str) -> RawSymbolInformation {
    RawSymbolInformation {
        symbol: sym.to_owned(),
        documentation: Vec::new(),
        relationships: Vec::new(),
        kind: 0,
        display_name: display_name.to_owned(),
        signature_documentation: None,
        enclosing_symbol: enc.to_owned(),
    }
}

fn sig_sym(sym: &str, display_name: &str, sig_text: &str) -> RawSymbolInformation {
    RawSymbolInformation {
        symbol: sym.to_owned(),
        documentation: Vec::new(),
        relationships: Vec::new(),
        kind: 0,
        display_name: display_name.to_owned(),
        signature_documentation: Some(Box::new(RawDocument {
            language: "rust".to_owned(),
            relative_path: String::new(),
            occurrences: Vec::new(),
            symbols: Vec::new(),
            text: sig_text.to_owned(),
            position_encoding: 0,
        })),
        enclosing_symbol: String::new(),
    }
}
