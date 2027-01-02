use std::collections::BTreeSet;

use archgate::cohesion::{CohesionFinding, WritePartitionPattern, analyze_cohesion};
use archgate::graph::analyze_workspace;
use archgate::scip::{
    RawDocument, RawIndex, RawOccurrence, RawSymbolInformation, ScipIndex, decode_scip_bytes,
};
use archgate::workspace::WorkspacePaths;
use prost::Message;

use crate::fixtures::make_temp_crate;

#[test]
fn coh001_detects_split_and_borrow_fields_patterns_and_skips_safe_structs() {
    let borrow_src = concat!(
        "pub struct Logger;\n",
        "impl Logger { pub fn info(&self) {} }\n",
        "pub struct Svc {\n",
        "    logger: Logger,\n",
        "    orders: Vec<i32>,\n",
        "    order_seq: u64,\n",
        "    metrics: u64,\n",
        "    metric_ticks: u64,\n",
        "}\n",
        "impl Svc {\n",
        "    pub fn push_order(&mut self, id: i32) { self.logger.info(); self.orders.push(id); self.order_seq += 1; }\n",
        "}\n",
        "impl Svc {\n",
        "    pub fn bump_metric(&mut self) { self.logger.info(); self.metrics += 1; self.metric_ticks += 1; }\n",
        "}\n",
    );
    let split_src = concat!(
        "pub struct SplitPair { a_items: Vec<i32>, a_count: usize, b_items: Vec<i32>, b_count: usize, b_cap: usize }\n",
        "impl SplitPair {\n",
        "    pub fn add_a(&mut self, v: i32) { self.a_items.push(v); self.a_count += 1; }\n",
        "    pub fn add_b(&mut self, v: i32) { self.b_items.push(v); self.b_count += 1; self.b_cap += 1; }\n",
        "}\n",
    );
    let safe_src = concat!(
        "pub struct Setter { a: i32, b: i32 }\n",
        "impl Setter {\n",
        "    pub fn set_a(&mut self, v: i32) { self.a = v; }\n",
        "    pub fn set_b(&mut self, v: i32) { self.b = v; }\n",
        "    pub fn with_a(mut self, v: i32) -> Self { self.a = v; self }\n",
        "}\n",
        "pub struct SmallPair { a: Vec<i32>, b: Vec<i32> }\n",
        "impl SmallPair {\n",
        "    pub fn add_a(&mut self, v: i32) { self.a.push(v); }\n",
        "    pub fn add_b(&mut self, v: i32) { self.b.push(v); }\n",
        "}\n",
        "pub struct SessionLike { pub renderer: Option<Vec<u8>>, width: u32, height: u32, scale: f32, scratch: Vec<i32> }\n",
        "impl SessionLike {\n",
        "    pub fn resize(&mut self, w: u32, h: u32, s: f32) { self.width = w; self.height = h; self.scale = s; }\n",
        "    pub fn step(&mut self) { if self.width > 0 { if let Some(r) = self.renderer.as_mut() { r.push(1); } } }\n",
        "    pub fn dump(&mut self) { if let Some(r) = self.renderer.as_mut() { r.clear(); } self.scratch.push(0); }\n",
        "}\n",
        "pub struct CoupledRaw { a1: u32, a2: u32, flag: bool, b1: u32, b2: u32 }\n",
        "impl CoupledRaw {\n",
        "    pub fn write_a(&mut self) { self.a1 += 1; self.a2 += 1; self.flag = true; }\n",
        "    pub fn write_b(&mut self) { if self.flag { self.b1 += 1; self.b2 += 1; } }\n",
        "}\n",
        "pub struct PublicDto { pub x: Vec<i32>, pub y: u64 }\n",
    );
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
            ref_occ(10, "demo/Logger#info()."),
            ref_occ(13, "demo/Logger#info()."),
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
fn coh004_flags_four_scattered_cfg_features_and_allows_three_or_contiguous() {
    let four_src = concat!(
        "#[cfg(feature = \"gpu\")] pub fn g1() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g2() {}\n",
        "pub fn common_mid() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g3() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn g4() {}\n",
    );
    let contiguous_src = concat!(
        "#[cfg(feature = \"tray\")] pub fn t1() {}\n",
        "#[cfg(feature = \"tray\")] pub fn t2() {}\n",
        "#[cfg(feature = \"tray\")] pub fn t3() {}\n",
        "#[cfg(feature = \"tray\")] pub fn t4() {}\n",
        "pub fn common_after() {}\n",
    );
    let three_src = concat!(
        "#[cfg(feature = \"gpu\")] pub fn k1() {}\n",
        "pub fn sep() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn k2() {}\n",
        "#[cfg(feature = \"gpu\")] pub fn k3() {}\n",
    );
    let tmp = make_temp_crate(
        "coh004_demo",
        &[
            (
                "src/lib.rs",
                "pub mod four;\npub mod contiguous;\npub mod three;\n",
            ),
            ("src/four.rs", four_src),
            ("src/contiguous.rs", contiguous_src),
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

#[test]
fn v6_coh003_exempts_same_component_parent_child_pub_super() {
    let tmp = make_temp_crate(
        "coh003_paint_pub_super",
        &[
            (
                "src/lib.rs",
                "pub mod paint;\npub mod provider;\npub mod consumer;\n",
            ),
            (
                "src/paint.rs",
                "mod overlay;\npub struct PaintState { pub(super) dirty: bool }\npub(super) fn flush_paint(s: &mut PaintState) { s.dirty = false; }\npub fn paint_tick(s: &mut PaintState) { overlay::draw_overlay(s); }\n",
            ),
            (
                "src/paint/overlay.rs",
                "use super::{PaintState, flush_paint};\npub(super) fn draw_overlay(s: &mut PaintState) { s.dirty = true; flush_paint(s); }\n",
            ),
            (
                "src/provider.rs",
                "pub struct ProvState { val: i32 }\npub(crate) fn ext_mut(p: &mut ProvState) { p.val += 1; }\n",
            ),
            (
                "src/consumer.rs",
                "pub fn run(p: &mut crate::provider::ProvState) { crate::provider::ext_mut(p); }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let scip = build_scip(vec![
        raw_doc(
            "src/paint.rs",
            vec![
                def_occ(2, "c/flush_paint()."),
                ref_occ(3, "c/draw_overlay()."),
            ],
            vec![simple_sym("c/flush_paint().", "flush_paint")],
        ),
        raw_doc(
            "src/paint/overlay.rs",
            vec![
                def_occ(1, "c/draw_overlay()."),
                ref_occ(1, "c/flush_paint()."),
            ],
            vec![simple_sym("c/draw_overlay().", "draw_overlay")],
        ),
        raw_doc(
            "src/provider.rs",
            vec![def_occ(1, "c/ext_mut().")],
            vec![simple_sym("c/ext_mut().", "ext_mut")],
        ),
        raw_doc(
            "src/consumer.rs",
            vec![ref_occ(0, "c/ext_mut().")],
            Vec::new(),
        ),
    ]);
    let rep = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);
    let coh003_syms: BTreeSet<String> = rep
        .findings
        .iter()
        .filter_map(|f| match f {
            CohesionFinding::RestrictedCoupling(c) => Some(c.symbol.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        coh003_syms,
        BTreeSet::from(["ext_mut".to_owned(), "flush_paint".to_owned()])
    );
}

#[test]
fn w2_coh003_flags_same_component_pub_crate() {
    let tmp = make_temp_crate(
        "coh003_guard_pub_crate",
        &[
            ("src/lib.rs", "pub mod guard;\n"),
            (
                "src/guard.rs",
                "mod shell;\npub struct GuardState { pub(crate) count: usize }\npub(crate) fn check_inner(g: &mut GuardState) { g.count += 1; }\npub fn guard_entry(g: &mut GuardState) { shell::lex_inner(g); }\n",
            ),
            (
                "src/guard/shell.rs",
                "pub(crate) fn lex_inner(g: &mut super::GuardState) { super::check_inner(g); }\n",
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let scip = build_scip(vec![
        raw_doc(
            "src/guard.rs",
            vec![def_occ(2, "c/check_inner()."), ref_occ(3, "c/lex_inner().")],
            vec![simple_sym("c/check_inner().", "check_inner")],
        ),
        raw_doc(
            "src/guard/shell.rs",
            vec![def_occ(0, "c/lex_inner()."), ref_occ(0, "c/check_inner().")],
            vec![simple_sym("c/lex_inner().", "lex_inner")],
        ),
    ]);
    let rep = analyze_cohesion(tmp.path(), &graph, Some(&scip), None);
    let coh003_syms: BTreeSet<String> = rep
        .findings
        .iter()
        .filter_map(|f| match f {
            CohesionFinding::RestrictedCoupling(c) => Some(c.symbol.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        coh003_syms,
        BTreeSet::from(["check_inner".to_owned(), "lex_inner".to_owned()])
    );
}

#[test]
fn w2_coh004_handles_cfg_all_with_key_value_predicates() {
    let src = concat!(
        "#[cfg(all(target_os = \"linux\", feature = \"gpu\"))]\npub fn g1() {}\n",
        "#[cfg(all(target_os = \"linux\", feature = \"gpu\"))]\npub fn g2() {}\n",
        "pub fn common_mid() {}\n",
        "#[cfg(all(target_os = \"linux\", feature = \"gpu\"))]\npub fn g3() {}\n",
        "#[cfg(all(target_os = \"linux\", feature = \"gpu\"))]\npub fn g4() {}\n",
    );
    let tmp = make_temp_crate(
        "coh004_cfg_all_kv",
        &[("src/lib.rs", "pub mod gpu;\n"), ("src/gpu.rs", src)],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let rep = analyze_cohesion(tmp.path(), &graph, None, None);
    assert_eq!(rep.findings.len(), 1);
    assert!(matches!(
        &rep.findings[0],
        CohesionFinding::CfgScattering(f)
            if f.file == "src/gpu.rs" && f.count == 4 && f.condition == "feature = \"gpu\""
    ));
}

#[test]
fn v67_coh001_requires_multi_field_partition_and_coh005_exempts_passive_transfer_bundle() {
    use std::fmt::Write as _;

    let widget_src = concat!(
        "pub struct Slider {\n",
        "    pct: String,\n",
        "    label: String,\n",
        "    change: Vec<u32>,\n",
        "    a: u32,\n",
        "    b: u32,\n",
        "}\n",
        "impl Slider {\n",
        "    pub fn sync_visuals(&mut self) { self.pct.push('1'); self.label.push('1'); }\n",
        "    pub fn on_input(&mut self, v: u32) { self.change.push(v); }\n",
        "    pub fn snap(&mut self, v: u32) { self.change.push(v); }\n",
        "}\n",
    );
    let mut sub_fields = String::new();
    for i in 0..8 {
        writeln!(sub_fields, "    pub(crate) f{i}: i32,").unwrap();
    }
    let bundle_src = format!(
        "pub(crate) struct SubA {{\n{sub_fields}}}\n\
         pub(crate) struct SubB {{\n{sub_fields}}}\n\
         pub(crate) struct SubC {{\n{sub_fields}}}\n\
         pub(crate) struct RootMountInputs {{\n\
             pub(crate) a: SubA,\n\
             pub(crate) b: SubB,\n\
             pub(crate) c: SubC,\n\
         }}\n"
    );
    let tmp = make_temp_crate(
        "v67_coh_precision",
        &[
            ("src/lib.rs", "pub mod slider;\npub mod bundle;\n"),
            ("src/slider.rs", widget_src),
            ("src/bundle.rs", &bundle_src),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let graph = analyze_workspace(&paths).unwrap();
    let rep = analyze_cohesion(tmp.path(), &graph, None, None);
    assert!(
        !rep.findings
            .iter()
            .any(|f| matches!(f, CohesionFinding::WritePartition(w) if w.struct_name == "Slider")),
        "single-field Emit partition must not trigger COH-001: {:?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(
            |f| matches!(f, CohesionFinding::GodBucket(g) if g.struct_name == "RootMountInputs")
        ),
        "passive 0-external-write *Inputs bundle must not trigger COH-005: {:?}",
        rep.findings
    );
}
