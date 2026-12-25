#[test]
fn round2_feat_dag_and_unreachable_regressions() {
    use archgate::boundary::{BoundaryMode, BoundaryOptions, run_boundary};
    use archgate::vcs::GitMode;
    use archgate::workspace::{AgentEnv, WorkspacePaths};
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"r2_web\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nweb-dom = []\n[target.'cfg(not(target_os = \"windows\"))'.dependencies]\ntokio = \"1\"\n[target.'cfg(any(target_arch = \"wasm32\", target_os = \"linux\"))'.dependencies]\ntaffy = \"0.5\"\n[target.'cfg(not(target_arch=\"wasm32\"))'.dependencies]\nwinit = \"0.30\"\n").unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), "#![forbid(unsafe_code)]\npub fn parity(n: u8) -> &'static str {\n    if n % 2 == 0 { \"even\" } else if n % 2 == 1 { \"odd\" } else { unreachable!() }\n}\npub fn nested_closure(x: Option<u8>) -> u8 {\n    match x { Some(v) => v, None => { let g = |b: u8| match b % 2 { 0 => 0, 1 => 1, _ => unreachable!() }; g(1) } }\n}\n").unwrap();
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let b_res = run_boundary(
        &paths,
        &BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        },
    )
    .unwrap();
    let dag_msgs: Vec<&str> = b_res
        .violations
        .iter()
        .filter(|d| d.rule_id == "ARCH-FEAT-DAG-003")
        .map(|d| d.message.as_str())
        .collect();
    assert!(
        dag_msgs.iter().any(|m| m.contains("tokio")),
        "expected tokio leak: {dag_msgs:?}"
    );
    assert!(
        dag_msgs.iter().any(|m| m.contains("taffy")),
        "expected taffy leak: {dag_msgs:?}"
    );
    assert!(
        !dag_msgs.iter().any(|m| m.contains("winit")),
        "unexpected winit leak: {dag_msgs:?}"
    );
    assert!(
        !b_res
            .violations
            .iter()
            .any(|d| d.message.contains("CHEAT-UNREACHABLE-001")),
        "unexpected CHEAT-UNREACHABLE-001: {:?}",
        b_res.violations
    );
}

#[test]
fn round2_facade_utf8_and_ast_lock_regressions() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let tmp = make_temp_crate(
        "round2_archgate_audit_regs",
        &[
            (
                "src/lib.rs",
                concat!(
                    "#![forbid(unsafe_code)]\n",
                    "pub fn bytes_head(input: &[u8]) -> &[u8] { &input[..4] }\n",
                    "#[cfg(test)] mod tests {\n",
                    "    #[test] fn benign_cfg_str() { let out = \"#[cfg(test)]\"; assert_eq!(out, \"#[cfg(test)]\"); assert_eq!(\"a\\nb\".lines().count(), 2); }\n",
                    "}\n",
                ),
            ),
            (
                "src/main.rs",
                concat!(
                    "#![forbid(unsafe_code)]\n",
                    "fn main() {}\n",
                    "#[cfg(all(test, not(target_arch = \"wasm32\")))]\n",
                    "mod tests { struct MockDomBackend(u8); #[test] fn ok() { let m = MockDomBackend(1); assert_eq!(m.0, 1); } }\n",
                ),
            ),
        ],
    );
    let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
    let a_res = run_audit(
        &paths,
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = a_res.report.signals.unwrap_or_default();
    assert!(
        !sigs
            .iter()
            .any(|s| s.rule_id == "SIG-FACADE-001" && s.file == "src/main.rs"),
        "MockDomBackend in cfg(test) triggered SIG-FACADE-001: {sigs:?}"
    );
    assert!(
        !sigs.iter().any(|s| s.rule_id == "SIG-UTF8-SLICE-001"),
        "byte slice triggered SIG-UTF8-SLICE-001: {sigs:?}"
    );
    assert!(
        !sigs.iter().any(|s| s.rule_id == "SIG-TEST-AST-LOCK-001"),
        "benign literal triggered SIG-TEST-AST-LOCK-001: {sigs:?}"
    );
}

#[test]
fn round2_lint_gov_blocks_allow_lints_and_comment_bypass() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let allowed = make_temp_crate(
        "r2_allowed_lints",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"r2_allowed\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints.clippy]\nunwrap_used = \"allow\"\n",
            ),
            ("src/lib.rs", "// #![forbid(unsafe_code)]\npub fn ok() {}\n"),
        ],
    );
    let allowed_res = run_audit(
        &WorkspacePaths::new(allowed.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(
        allowed_res
            .report
            .hygiene
            .iter()
            .any(|h| h.kind == "HYG-LINTS-GAP-001"),
        "unwrap_used = \"allow\" must trigger HYG-LINTS-GAP-001"
    );
    let sigs = allowed_res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "LINT-GOV-002" && s.detail.contains("unwrap_used")),
        "unwrap_used = \"allow\" must trigger LINT-GOV-002: {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "LINT-GOV-002" && s.detail == "missing_unsafe_code_attr"),
        "commented #![forbid(unsafe_code)] must still trigger LINT-GOV-002: {sigs:?}"
    );
}

#[test]
fn round3_utf8_guard_polarity_and_field_receiver() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let tmp = make_temp_crate(
        "r3_utf8",
        &[(
            "src/lib.rs",
            concat!(
                "pub struct Holder { pub label: String }\n",
                "impl Holder {\n",
                "    pub fn bad_neg(s: &str, n: usize) -> &str {\n",
                "        if !s.is_char_boundary(n) { return &s[..n]; }\n",
                "        &s[..n]\n",
                "    }\n",
                "    pub fn good_early(s: &str, n: usize) -> &str {\n",
                "        if !s.is_char_boundary(n) { return s; }\n",
                "        &s[..n]\n",
                "    }\n",
                "    pub fn bad_other(&self, other: &Holder, n: usize) -> &str {\n",
                "        if other.label.is_char_boundary(n) { return &self.label[..n]; }\n",
                "        \"\"\n",
                "    }\n",
                "}\n",
            ),
        )],
    );
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    let lines: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-UTF8-SLICE-001")
        .map(|s| s.line)
        .collect();
    assert!(
        lines.contains(&4),
        "negated guard must flag line 4: {sigs:?}"
    );
    assert!(
        !lines.contains(&5),
        "early-return guard clears line 5: {sigs:?}"
    );
    assert!(
        !lines.contains(&9),
        "early-return guard clears line 9: {sigs:?}"
    );
    assert!(
        lines.contains(&12),
        "other.label must not guard self.label: {sigs:?}"
    );
}

#[test]
fn round3_clamp_direction_and_closure_isolation() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let tmp = make_temp_crate(
        "r3_clamp",
        &[(
            "src/lib.rs",
            concat!(
                "pub fn bad_clamp(a: f32, b: f32, v: f32) -> f32 {\n",
                "    let lo = a.max(0.0); let hi = b.max(0.0); v.clamp(lo, hi)\n",
                "}\n",
                "pub fn bad_min(lo: f32, hi: f32, v: f32) -> f32 {\n",
                "    let safe_hi = hi.min(lo); v.clamp(lo, safe_hi)\n",
                "}\n",
                "pub fn good_dir(lo: f32, hi: f32, v: f32) -> f32 {\n",
                "    let safe_hi = hi.max(lo); v.clamp(lo, safe_hi)\n",
                "}\n",
                "pub fn bad_closure(lo: f32, hi: f32) -> impl Fn(f32, f32, f32) -> f32 {\n",
                "    let _safe = hi.max(lo); move |lo, hi, v| v.clamp(lo, hi)\n",
                "}\n",
            ),
        )],
    );
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    let lines: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    assert!(
        lines.contains(&2),
        "two unrelated .max bounds must flag: {sigs:?}"
    );
    assert!(lines.contains(&5), "hi.min(lo) must flag: {sigs:?}");
    assert!(!lines.contains(&8), "hi.max(lo) must pass: {sigs:?}");
    assert!(
        lines.contains(&11),
        "closure must not inherit clamp locals: {sigs:?}"
    );
}

#[test]
fn round3_sans_io_test_skip_and_inline_mod_facade() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let make_temp_crate = |n: &str, fs: &[(&str, &str)]| {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::write(
            t.path().join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        for &(rel, body) in fs {
            let f = t.path().join(rel);
            if let Some(p) = f.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(f, body).unwrap();
        }
        t
    };

    let tmp = make_temp_crate(
        "r3_io_facade",
        &[(
            "src/lib.rs",
            concat!(
                "pub trait Sink { fn send(&self); }\n",
                "mod real { use super::Sink; pub struct RealSink; impl Sink for RealSink { fn send(&self) {} } }\n",
                "pub struct MockSink; impl Sink for MockSink { fn send(&self) {} }\n",
                "#[test] fn probe() { let p = std::path::Path::new(\"a\"); assert!(!p.is_file()); }\n",
            ),
        )],
    );
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        !sigs.iter().any(|s| s.rule_id == "ARCH-SANS-IO-002"),
        "test fn must skip sans-io: {sigs:?}"
    );
    assert!(
        !sigs.iter().any(|s| s.detail == "mock_only_trait:Sink"),
        "inline mod impl counts as real: {sigs:?}"
    );
}
