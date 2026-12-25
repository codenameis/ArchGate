#[test]
fn round4_dotted_float_guard_shadow_clamp_nested_hash_and_match_utf8() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r4_signals\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        concat!(
            "pub struct Boxed { pub width: f32, pub a: i32 }\n",
            "pub struct Outer { pub inner: Boxed }\n",
            "impl std::hash::Hash for Outer {\n",
            "    fn hash<H: std::hash::Hasher>(&self, _h: &mut H) {\n",
            "        let Outer { inner: Boxed { a: _, .. } } = self;\n",
            "    }\n}\n",
            "pub fn good_dotted(s: &Boxed) -> bool {\n",
            "    if !s.width.is_finite() { return false; } s.width <= 0.0\n}\n",
            "pub fn bad_abs(s: &Boxed) -> bool { s.width.abs() <= 0.0 }\n",
            "pub fn bad_shadow_clamp(lo: f32, hi: f32, v: f32) -> f32 {\n",
            "    let safe_hi = hi.max(lo); let lo = 99.0; v.clamp(lo, safe_hi)\n}\n",
            "pub fn bad_match_utf8(flag: bool, s: &str, n: usize) -> &str {\n",
            "    match flag { true => if !s.is_char_boundary(n) { return \"\"; }, false => {} }\n",
            "    &s[..n]\n}\n",
        ),
    )
    .unwrap();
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
        sigs.iter()
            .any(|s| s.rule_id == "SIG-HASH-WILDCARD-001" && s.line == 5),
        "{sigs:?}"
    );
    let fg: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    assert!(
        !fg.contains(&9),
        "s.width.is_finite() must guard line 9: {sigs:?}"
    );
    assert!(
        fg.contains(&11),
        "s.width.abs() <= 0.0 must flag line 11: {sigs:?}"
    );
    assert!(
        fg.contains(&13),
        "shadowed lo must invalidate clamp bound: {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-UTF8-SLICE-001" && s.line == 17),
        "match arm diverging-if must not leak: {sigs:?}"
    );
}

#[test]
fn round4_virtual_ws_feat_dag() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use tempfile::TempDir;
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("a/src")).unwrap();
    std::fs::write(tmp.path().join("Cargo.toml"), "[workspace]\nmembers = [\"a\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n[workspace.dependencies]\ntaffy = \"0.1\"\n").unwrap();
    std::fs::write(tmp.path().join("a/Cargo.toml"), "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nweb-dom = [\"dep:taffy\"]\n[dependencies]\ntaffy = { workspace = true, optional = true }\n").unwrap();
    std::fs::write(tmp.path().join("a/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    for args in [&["init"][..], &["add", "."], &["commit", "-m", "init"]] {
        let o = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@a.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(tmp.path())
            .output()
            .unwrap();
        assert!(o.status.success());
    }
    std::fs::write(tmp.path().join("Cargo.toml"), "[workspace]\nmembers = [\"a\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n[workspace.dependencies]\ntaffy = \"0.2\"\n").unwrap();
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::TouchedOnly,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter().any(|s| s.rule_id == "ARCH-FEAT-DAG-003"
            && s.file == "a/Cargo.toml"
            && s.message.contains("taffy")),
        "virtual root edit must check members: {sigs:?}"
    );
}

#[test]
fn round4_hybrid_root_lints() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use tempfile::TempDir;
    let hyb = TempDir::new().unwrap();
    std::fs::create_dir_all(hyb.path().join("src")).unwrap();
    std::fs::write(hyb.path().join("Cargo.toml"), "[package]\nname = \"hyb\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n").unwrap();
    std::fs::write(hyb.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let hres = run_audit(
        &WorkspacePaths::new(hyb.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::FullRepo,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::Off,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let hsigs = hres.report.signals.unwrap_or_default();
    assert!(
        hsigs.iter().any(|s| s.rule_id == "LINT-GOV-002"
            && s.detail == "missing_unsafe_code_attr"
            && s.file == "src/lib.rs"),
        "hybrid root must require #![forbid(unsafe_code)]: {hsigs:?}"
    );
}

#[test]
fn round5_hybrid_root_feat_dag() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use tempfile::TempDir;
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("sub/src")).unwrap();
    let root_toml = "[package]\nname = \"hyb\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints.rust]\nunsafe_code = \"forbid\"\n[workspace]\nmembers = [\"sub\"]\n[workspace.dependencies]\n";
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        format!("{root_toml}taffy = \"0.1\"\n"),
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), "pub fn root() {}\n").unwrap();
    std::fs::write(tmp.path().join("sub/Cargo.toml"), "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nweb-dom = [\"dep:taffy\"]\n[dependencies]\ntaffy = { workspace = true, optional = true }\n").unwrap();
    std::fs::write(tmp.path().join("sub/src/lib.rs"), "pub fn sub() {}\n").unwrap();
    for args in [&["init"][..], &["add", "."], &["commit", "-m", "init"]] {
        let o = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@a.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(tmp.path())
            .output()
            .unwrap();
        assert!(o.status.success());
    }
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        format!("{root_toml}taffy = \"0.2\"\n"),
    )
    .unwrap();
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::TouchedOnly,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter().any(|s| s.rule_id == "ARCH-FEAT-DAG-003"
            && s.file == "sub/Cargo.toml"
            && s.message.contains("taffy")),
        "hybrid root edit must check unlinked member: {sigs:?}"
    );
}

#[test]
fn round5_hybrid_root_pkg_lints() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    use tempfile::TempDir;
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("sub/src")).unwrap();
    std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"hyb\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints.rust]\nunsafe_code = \"forbid\"\n[workspace]\nmembers = [\"sub\"]\n").unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), "pub fn root() {}\n").unwrap();
    std::fs::write(
        tmp.path().join("sub/Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("sub/src/lib.rs"), "pub fn sub() {}\n").unwrap();
    let full = run_audit(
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
    let fsigs = full.report.signals.unwrap_or_default();
    assert!(
        !fsigs
            .iter()
            .any(|s| s.detail == "missing_unsafe_code_attr" && s.file == "src/lib.rs"),
        "hybrid root src/lib.rs must stay exempt: {fsigs:?}"
    );
    assert!(
        fsigs.iter().any(|s| s.rule_id == "LINT-GOV-002"
            && s.detail == "missing_unsafe_code_attr"
            && s.file == "sub/src/lib.rs"),
        "hybrid root [lints] must not exempt sub crate: {fsigs:?}"
    );
    assert!(
        full.report
            .hygiene
            .iter()
            .any(|h| h.kind == "LINT-GOV-002" && h.file == "sub/Cargo.toml"),
        "hybrid root [lints] must check sub/Cargo.toml: {:?}",
        full.report.hygiene
    );
}

#[test]
fn round5_finite_guard_polarity_shadow_nan_clamp_and_hash_params() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r5_surv\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), concat!(
        "pub struct S { pub width: f32, pub a: i32 }\n",
        "impl std::hash::Hash for S {\n",
        "    fn hash<H: std::hash::Hasher>(&self, _h: &mut H) {\n",
        "        let (S { a: _, .. }) = *self;\n",
        "        let _f = |S { a: _, .. }: S| {};\n",
        "    }\n}\n",
        "pub fn order(width: f32) -> bool { let b = width <= 0.0; if !width.is_finite() { return false; } b }\n",
        "pub fn fall(width: f32) -> bool { if width.is_finite() { return true; } width <= 0.0 }\n",
        "pub fn then_bad(width: f32) -> bool { if !width.is_finite() { width <= 0.0 } else { false } }\n",
        "pub fn else_bad(width: f32) -> bool { if width.is_finite() { true } else { width <= 0.0 } }\n",
        "pub fn or_bad(width: f32) -> bool { if width.is_finite() || width <= 0.0 { true } else { false } }\n",
        "pub fn dot_shadow(s: S, other: S) -> bool {\n",
        "    if !s.width.is_finite() { return false; } let s = other; s.width <= 0.0\n}\n",
        "pub fn nan_clamp(v: f32) -> f32 { v.clamp(f32::NAN, 1.0f32.max(f32::NAN)) }\n",
        "pub fn assign_bad(mut width: f32) -> bool {\n",
        "    if !width.is_finite() { return false; } width = f32::NAN; width <= 0.0\n}\n",
        "pub fn good_pol(width: f32) -> bool { if !width.is_finite() { return false; } width <= 0.0 }\n",
        "pub fn if_let_and(width: f32, opt: Option<f32>) -> bool {\n",
        "    if !width.is_finite() { return false; } if let Some(width) = opt && width <= 0.0 { return true; } false\n}\n",
        "pub fn blk_resurrect(mut width: f32) -> bool {\n",
        "    if !width.is_finite() { return false; } { width = f32::NAN; } width <= 0.0\n}\n",
        "pub fn cmpd_assign(mut width: f32) -> bool {\n",
        "    if !width.is_finite() { return false; } width += f32::NAN; width <= 0.0\n}\n",
        "pub fn nan_loc(hi: f32, v: f32) -> f32 { let lo = f32::NAN; let safe_hi = hi.max(lo); v.clamp(lo, safe_hi) }\n",
        "pub fn inv_lit(v: f32) -> f32 { v.clamp(10.0, 2.0) }\n",
    )).unwrap();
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
    let hw: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-HASH-WILDCARD-001")
        .map(|s| s.line)
        .collect();
    assert!(
        hw.contains(&4) && hw.contains(&5),
        "hash wildcards: {sigs:?}"
    );
    let fg: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    for line in [8, 9, 10, 11, 12, 14, 16, 18, 22, 25, 28, 30, 31] {
        assert!(
            fg.contains(&line),
            "expected float guard on line {line}: {fg:?}"
        );
    }
    assert!(
        !fg.contains(&20),
        "valid polarity must not flag line 20: {fg:?}"
    );
}

#[test]
fn round5_rm_signals_closure_match_destructure_and_assign() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r5_rm\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        concat!(
            "pub fn closure_leak(s: &str, n: usize) -> &str {\n",
            "    if !s.is_char_boundary(n) { return \"\"; }\n",
            "    let g = |s: &str, n: usize| &s[..n];\n",
            "    g(s, n)\n",
            "}\n",
            "pub fn match_drop(c: &std::cell::RefCell<i32>, flag: bool, cb: impl FnOnce()) {\n",
            "    let g = c.borrow_mut();\n",
            "    match flag { true => drop(g), false => cb() }\n",
            "}\n",
            "pub fn destr_assign(mut s: &str, n: usize) -> &str {\n",
            "    if !s.is_char_boundary(n) { return \"\"; }\n",
            "    let (s, _) = (\"a\", 0);\n",
            "    let _ = &s[..n];\n",
            "    if !s.is_char_boundary(n) { return \"\"; }\n",
            "    s = \"b\";\n",
            "    &s[..n]\n",
            "}\n",
            "pub fn r6_rm(mut s: &str, opt: Option<&str>, n: usize, xs: &[&str]) -> usize {\n",
            "    if !s.is_char_boundary(n) { return 0; }\n",
            "    if let Some(s) = opt && &s[..n] == \"a\" { return 1; }\n",
            "    for &s in xs { let _ = &s[..n]; }\n",
            "    let (s, _) = (&[1u8, 2, 3, 4][..], 0);\n",
            "    let _ = &s[..n];\n",
            "    0\n",
            "}\n",
        ),
    )
    .unwrap();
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
    let u8l: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-UTF8-SLICE-001")
        .map(|s| s.line)
        .collect();
    for line in [3, 13, 16, 20, 21] {
        assert!(u8l.contains(&line), "missing utf8 line {line}: {sigs:?}");
    }
    assert!(
        !u8l.contains(&23),
        "destr bytes must not flag line 23: {sigs:?}"
    );
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-BORROW-REENTRY-001" && s.line == 8),
        "match arm drop(g) must not leak across arms: {sigs:?}"
    );
}

#[test]
fn round6_scope_resurrection_and_while_let() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r6_scope\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("src/lib.rs"),
        concat!(
            "pub struct S { pub width: f32, pub label: String }\n",
            "impl S {\n",
            "    pub fn deref_self(&mut self, n: usize) -> &str {\n",
            "        if !self.label.is_char_boundary(n) { return \"\"; }\n",
            "        (*self).label = \"b\".into();\n",
            "        &self.label[..n]\n",
            "    }\n",
            "}\n",
            "pub fn let_mut_blk(w: f32, mut opt: Option<f32>) -> bool {\n",
            "    let mut width = w;\n",
            "    if !width.is_finite() { return false; }\n",
            "    let _ok = width <= 0.0;\n",
            "    while let Some(width) = opt { let _ = width <= 0.0; opt = None; }\n",
            "    { width = f32::NAN; }\n",
            "    width <= 0.0\n",
            "}\n",
            "pub fn deref_lhs(s: &mut S) -> bool {\n",
            "    if !s.width.is_finite() { return false; }\n",
            "    (*s).width = f32::NAN;\n",
            "    s.width <= 0.0\n",
            "}\n",
        ),
    )
    .unwrap();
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
    let fg: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    assert!(
        !fg.contains(&12),
        "guarded outer width must pass line 12: {fg:?}"
    );
    for line in [13, 15, 20] {
        assert!(
            fg.contains(&line),
            "expected float guard on line {line}: {sigs:?}"
        );
    }
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-UTF8-SLICE-001" && s.line == 6),
        "(*self).label deref assign must flag line 6: {sigs:?}"
    );
}

#[test]
fn round7_cond_mut_destr_tuple_and_shadowed_drop() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r7_regs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), concat!(
        "pub fn c_and(mut width: f32) -> bool {\n",
        "    if width.is_finite() && { width = f32::NAN; true } { width <= 0.0 } else { false }\n}\n",
        "pub fn d_ass(mut width: f32) -> bool {\n",
        "    if !width.is_finite() { return false; } (width, _) = (f32::NAN, 0); width <= 0.0\n}\n",
        "pub fn t_str(s: &str, n: usize) -> &str {\n",
        "    if !s.is_char_boundary(n) { return \"\"; } let (s, _) = (s, 0); &s[..n]\n}\n",
        "pub fn t_typ(get_str: fn() -> &'static str, n: usize) -> &'static str {\n",
        "    let (s, _): (&str, i32) = (get_str(), 0); &s[..n]\n}\n",
        "pub fn s_drop(c: &std::cell::RefCell<i32>, cb: impl FnOnce()) {\n",
        "    let g = c.borrow_mut(); let g = 0i32; drop(g); cb();\n}\n",
    )).unwrap();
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
    let fg: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-FLOAT-NAN-GUARD-001")
        .map(|s| s.line)
        .collect();
    assert!(fg.contains(&2) && fg.contains(&5), "float regs: {sigs:?}");
    let u8l: Vec<usize> = sigs
        .iter()
        .filter(|s| s.rule_id == "SIG-UTF8-SLICE-001")
        .map(|s| s.line)
        .collect();
    assert!(u8l.contains(&8) && u8l.contains(&11), "utf8 regs: {sigs:?}");
    assert!(
        sigs.iter()
            .any(|s| s.rule_id == "SIG-BORROW-REENTRY-001" && s.line == 14),
        "shadowed drop: {sigs:?}"
    );
}

#[test]
fn round7_root_unsafe_removal_touched_only() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("m/src")).unwrap();
    let base = "[workspace]\nmembers = [\"m\"]\n[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = \"deny\"\nunused_must_use = \"deny\"\nlet_underscore_drop = \"deny\"\n";
    let clip = "[workspace.lints.clippy]\nunwrap_used = \"deny\"\nexpect_used = \"deny\"\npanic = \"deny\"\ntodo = \"deny\"\nunimplemented = \"deny\"\ndbg_macro = \"deny\"\nlet_underscore_must_use = \"deny\"\nallow_attributes = \"deny\"\ndisallowed_methods = \"deny\"\nperf = \"deny\"\n";
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        format!("{base}unsafe_code = \"forbid\"\n{clip}"),
    )
    .unwrap();
    std::fs::write(tmp.path().join("m/Cargo.toml"), "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints]\nworkspace = true\n").unwrap();
    std::fs::write(tmp.path().join("m/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    for args in [&["init"][..], &["add", "."], &["commit", "-m", "init"]] {
        let o = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@a.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(tmp.path())
            .output()
            .unwrap();
        assert!(o.status.success());
    }
    std::fs::write(tmp.path().join("Cargo.toml"), format!("{base}{clip}")).unwrap();
    let res = run_audit(
        &WorkspacePaths::new(tmp.path(), None).unwrap(),
        &AuditOptions {
            scope_mode: AuditScopeMode::TouchedOnly,
            scip_mode: ScipMode::Off,
            git_mode: GitMode::On,
            max_hygiene: 50,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    let sigs = res.report.signals.unwrap_or_default();
    assert!(
        sigs.iter().any(|s| s.rule_id == "LINT-GOV-002"
            && s.detail == "missing_unsafe_code_attr"
            && s.file == "m/src/lib.rs"),
        "touched root unsafe removal must check inheriting member: {sigs:?}"
    );
}

#[test]
fn round8_shadow_reentry_tuple_struct_and_destr_nan() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r8_regs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let src = concat!(
        "struct Pair(f32, i32);\nstruct StrPair(&'static str, i32);\n",
        "pub fn self_s(s: &str, n: usize) -> &str { let s = s; &s[..n] }\n",
        "pub fn self_nan(hi: f32, v: f32) -> f32 { let lo = f32::NAN; let lo = lo; let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn lc_b(c: &std::cell::RefCell<i32>, o: Option<i32>, cb: impl FnOnce()) { let g = c.borrow_mut(); if let Some(g) = o { drop(g); cb(); } }\n",
        "pub fn lc_m(c: &mut std::sync::Mutex<Vec<i32>>, o: Option<i32>) { let g = c.lock(); if let Some(g) = o { drop(g); c.clear(); } }\n",
        "pub fn rs_b(c: &std::cell::RefCell<i32>, d: &std::cell::RefCell<i32>, cb: impl FnOnce()) { let g = c.borrow_mut(); let g = d.borrow_mut(); drop(g); cb(); }\n",
        "pub fn rs_m(c: &mut std::sync::Mutex<Vec<i32>>, d: &std::sync::Mutex<i32>) { let g = c.lock(); let g = d.lock(); drop(g); c.clear(); }\n",
        "pub fn ts_f(mut width: f32) -> bool { if !width.is_finite() { return false; } Pair(width, _) = Pair(f32::NAN, 0); width <= 0.0 }\n",
        "pub fn ts_s(mut s: &'static str, n: usize) -> &'static str { if !s.is_char_boundary(n) { return \"\"; } StrPair(s, _) = StrPair(\"b\", 0); &s[..n] }\n",
        "pub fn dn_a(mut lo: f32, hi: f32, v: f32) -> f32 { (lo, _) = (f32::NAN, 0); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn dn_l(hi: f32, v: f32) -> f32 { let (lo, _) = (f32::NAN, 0); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn lc_chain(c: &std::cell::RefCell<i32>, o: Option<i32>, cb: impl FnOnce()) { let g = c.borrow_mut(); if let Some(g) = o && { drop(g); cb(); true } {} }\n",
    );
    std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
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
    let has = |rule: &str, line: usize| sigs.iter().any(|s| s.rule_id == rule && s.line == line);
    assert!(
        has("SIG-UTF8-SLICE-001", 3) && has("SIG-UTF8-SLICE-001", 10),
        "{sigs:?}"
    );
    assert!(
        has("SIG-FLOAT-NAN-GUARD-001", 4) && has("SIG-FLOAT-NAN-GUARD-001", 9),
        "{sigs:?}"
    );
    assert!(
        has("SIG-FLOAT-NAN-GUARD-001", 11) && has("SIG-FLOAT-NAN-GUARD-001", 12),
        "{sigs:?}"
    );
    assert!(
        has("SIG-BORROW-REENTRY-001", 5)
            && has("SIG-BORROW-REENTRY-001", 7)
            && has("SIG-BORROW-REENTRY-001", 13),
        "{sigs:?}"
    );
    assert!(
        has("SIG-REFCELL-DROP-001", 6) && has("SIG-REFCELL-DROP-001", 8),
        "{sigs:?}"
    );
}

#[test]
fn round9_path_match_swap_peel_rest_and_cond_nan() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r9_regs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let src = concat!(
        "struct Pair(f32, i32);\n",
        "fn safe_pair(_x: f32) -> Pair { Pair(1.0, 0) }\n",
        "fn parse_fin(x: f32) -> Option<f32> { x.is_finite().then_some(x) }\n",
        "pub fn fp_call(mut lo: f32, hi: f32, v: f32) -> f32 { Pair(lo, _) = safe_pair(f32::NAN); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn fp_let(hi: f32, v: f32) -> f32 { let Some(lo) = parse_fin(f32::NAN) else { return v; }; let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn fn_swap(hi: f32, v: f32) -> f32 { let (mut lo, mut ok) = (f32::NAN, 0.0f32); (lo, ok) = (0.0, lo); let sh = hi.max(ok); v.clamp(ok, sh) }\n",
        "pub fn fp_ord(hi: f32, v: f32) -> f32 { let (mut a, mut b) = (0.0f32, 0.0f32); (a, b) = (f32::NAN, a); let sh = hi.max(b); v.clamp(b, sh) }\n",
        "pub fn peel(hi: f32, v: f32) -> f32 { let &(lo, _): &(f32, i32) = &(f32::NAN, 0); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn rest_ok(n: usize) -> &'static [u8] { let (.., b): (&str, &str, &[u8]) = (\"a\", \"b\", b\"c\"); &b[..n] }\n",
        "pub fn rest_str(n: usize) -> &'static str { let (.., s): (&[u8], &[u8], &str) = (b\"a\", b\"b\", \"hi\"); &s[..n] }\n",
        "pub fn rest_nan(hi: f32, v: f32) -> f32 { let [.., lo] = [0.0f32, 1.0, f32::NAN]; let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn cond_nan(flag: bool, hi: f32, v: f32) -> f32 { let mut lo = f32::NAN; if flag { (lo, _) = (0.0, 0); } let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn wrap_str(s: &str, n: usize) -> &str { let (s): &str = s; &s[..n] }\n",
    );
    std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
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
    let has = |rule: &str, line: usize| sigs.iter().any(|s| s.rule_id == rule && s.line == line);
    for line in [4, 5, 7] {
        assert!(
            !has("SIG-FLOAT-NAN-GUARD-001", line),
            "fp line {line}: {sigs:?}"
        );
    }
    for line in [6, 8, 11, 12] {
        assert!(
            has("SIG-FLOAT-NAN-GUARD-001", line),
            "fn line {line}: {sigs:?}"
        );
    }
    assert!(!has("SIG-UTF8-SLICE-001", 9), "fp line 9: {sigs:?}");
    assert!(
        has("SIG-UTF8-SLICE-001", 10) && has("SIG-UTF8-SLICE-001", 13),
        "{sigs:?}"
    );
}

#[test]
fn round10_slice_rest_at_subpat_qself_and_destr_rest() {
    use archgate::audit::{AuditOptions, AuditScopeMode, run_audit};
    use archgate::scip::ScipMode;
    use archgate::vcs::GitMode;
    use archgate::workspace::WorkspacePaths;
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"r10_regs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let src = concat!(
        "struct Triple(f32, f32, f32);\n",
        "struct Pair(f32, i32); trait Tr { fn Pair(_: f32, _: i32) -> Pair { Pair(1.0, 0) } } impl Tr for () {}\n",
        "pub fn sr_fn(hi: f32, v: f32) -> f32 { let [r @ .., lo] = [0.0f32, 1.0, f32::NAN]; let _ = r; let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn sr_fp(hi: f32, v: f32) -> f32 { let [r @ .., ok] = [0.0f32, f32::NAN, 1.0]; let _ = r; let sh = hi.max(ok); v.clamp(ok, sh) }\n",
        "pub fn at_s(s: &str, n: usize) -> &str { let a @ s: &str = s; let _ = a; &s[..n] }\n",
        "pub fn at_t(n: usize) -> &'static str { let a @ (s, _) = (\"hi\", 0); let _ = a; &s[..n] }\n",
        "pub fn dr_t(mut lo: f32, hi: f32, v: f32) -> f32 { (.., lo) = (0.0f32, 1.0, f32::NAN); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn dr_a(mut lo: f32, hi: f32, v: f32) -> f32 { [.., lo] = [0.0f32, 1.0, f32::NAN]; let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn dr_c(mut lo: f32, hi: f32, v: f32) -> f32 { Triple(.., lo) = Triple(0.0f32, 1.0, f32::NAN); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
        "pub fn qs_fp(hi: f32, v: f32) -> f32 { let Pair(lo, _) = <() as Tr>::Pair(f32::NAN, 0); let sh = hi.max(lo); v.clamp(lo, sh) }\n",
    );
    std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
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
    let has = |rule: &str, line: usize| sigs.iter().any(|s| s.rule_id == rule && s.line == line);
    for line in [3, 7, 8, 9] {
        assert!(
            has("SIG-FLOAT-NAN-GUARD-001", line),
            "fn line {line}: {sigs:?}"
        );
    }
    for line in [4, 10] {
        assert!(
            !has("SIG-FLOAT-NAN-GUARD-001", line),
            "fp line {line}: {sigs:?}"
        );
    }
    assert!(
        has("SIG-UTF8-SLICE-001", 5) && has("SIG-UTF8-SLICE-001", 6),
        "{sigs:?}"
    );
}
