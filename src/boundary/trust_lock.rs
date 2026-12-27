use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use globset::{Glob, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::spanned::Spanned;
use syn::{Item, Stmt};
use walkdir::WalkDir;

use crate::graph::rules::is_test_fn_attr;
use crate::policy::{
    RATTLE_SCHEMA_VERSION, RattleDiagnostic, RattleExitCode, RattleGateConfig,
    check_cargo_toml_lock, normalize_rel_path,
};
use crate::vcs::VcsBackend;
use crate::workspace::{self, AgentEnv, TerminalMode, WorkspacePaths, encode_hex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustLockDoc {
    pub schema_version: String,
    pub base_oid: String,
    pub file_hashes: BTreeMap<String, String>,
    pub locked_specs: BTreeMap<String, String>,
    #[serde(default)]
    pub approved_test_removals: BTreeSet<String>,
}

impl Default for TrustLockDoc {
    fn default() -> Self {
        Self {
            schema_version: RATTLE_SCHEMA_VERSION.to_owned(),
            base_oid: String::new(),
            file_hashes: BTreeMap::new(),
            locked_specs: BTreeMap::new(),
            approved_test_removals: BTreeSet::new(),
        }
    }
}

pub fn load_trust_lock(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<Option<TrustLockDoc>, String> {
    let lock_path = root.join(&cfg.workspace().lock_file);
    match std::fs::read_to_string(&lock_path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|err| format!("corrupt trust lock {}: {err}", lock_path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read trust lock {}: {err}",
            lock_path.display()
        )),
    }
}

pub fn save_trust_lock(
    root: &Path,
    cfg: &RattleGateConfig,
    doc: &TrustLockDoc,
) -> Result<(), String> {
    let lock_path = root.join(&cfg.workspace().lock_file);
    workspace::write_json_atomic(&lock_path, doc).map_err(|err| err.to_string())
}

pub fn seal_trust_substrate_with_tty(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    agent_env: AgentEnv,
    terminal_mode: TerminalMode,
    approved_test_removals: &[String],
) -> Result<TrustLockDoc, String> {
    if agent_env.is_agent() || terminal_mode == TerminalMode::NonInteractive {
        return Err(
            "trust-lock requires an interactive human operator TTY without agent env vars"
                .to_owned(),
        );
    }
    let existing = load_trust_lock(&paths.root, cfg)?.unwrap_or_default();
    let base_oid = paths.read_head_oid().map_err(|err| err.to_string())?;
    let file_hashes = collect_protected_hashes(&paths.root, cfg)?;
    let locked_specs = collect_spec_hashes(&paths.root, cfg)?;
    let mut removals = existing.approved_test_removals;
    for r in approved_test_removals {
        if !r.trim().is_empty() {
            removals.insert(r.trim().to_owned());
        }
    }
    let doc = TrustLockDoc {
        schema_version: RATTLE_SCHEMA_VERSION.to_owned(),
        base_oid,
        file_hashes,
        locked_specs,
        approved_test_removals: removals,
    };
    save_trust_lock(&paths.root, cfg, &doc)?;
    Ok(doc)
}

#[must_use]
pub fn verify_trust_substrate(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    dirty_files: &BTreeSet<String>,
) -> Vec<RattleDiagnostic> {
    verify_trust_substrate_with_base(paths, vcs, cfg, "HEAD", dirty_files)
}

#[must_use]
pub fn verify_trust_substrate_with_base(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
) -> Vec<RattleDiagnostic> {
    let mut out = Vec::new();
    check_hostile_env(&mut out);

    let lock_opt = match load_trust_lock(&paths.root, cfg) {
        Ok(doc) => doc,
        Err(msg) => {
            push_trust(
                &mut out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: &cfg.workspace().lock_file,
                    line: 1,
                    message: msg,
                    fix: "re-seal trust substrate via human operator 'rattle-gate trust-lock'",
                },
            );
            return out;
        }
    };

    if let Some(lock) = &lock_opt {
        verify_locked_hashes(&paths.root, lock, &mut out);
    } else {
        check_missing_trust_lock(paths, vcs, cfg, base_ref, &mut out);
    }
    if cfg.trust_boundary().lock_cargo_lints && vcs.has_baseline(paths) {
        verify_dirty_cargo_manifests(paths, vcs, base_ref, dirty_files, &mut out);
    }
    if cfg.trust_boundary().lock_existing_tests && vcs.has_baseline(paths) {
        let approved = lock_opt.as_ref().map(|l| &l.approved_test_removals);
        verify_baseline_tests_against(paths, vcs, base_ref, dirty_files, approved, &mut out);
    }
    out
}

fn check_missing_trust_lock(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    cfg: &RattleGateConfig,
    base_ref: &str,
    out: &mut Vec<RattleDiagnostic>,
) {
    let base_had_lock = match vcs.ref_file_contents(paths, base_ref, &cfg.workspace().lock_file) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(err) => {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: &cfg.workspace().lock_file,
                    line: 1,
                    message: format!("failed to verify trust lock presence in {base_ref}: {err}"),
                    fix: "ensure VCS baseline is readable before running verification",
                },
            );
            false
        }
    };
    let has_specs = if cfg.mermaid().require_locked_hash {
        match collect_spec_hashes(&paths.root, cfg) {
            Ok(map) => !map.is_empty(),
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: &cfg.mermaid().spec_dir,
                        line: 1,
                        message: format!("failed to scan specs directory: {err}"),
                        fix: "fix unreadable or symlinked spec files before verification",
                    },
                );
                false
            }
        }
    } else {
        false
    };
    if base_had_lock || has_specs {
        push_trust(
            out,
            TrustDiag {
                rule_id: "RG-TRUST-001",
                file: &cfg.workspace().lock_file,
                line: 1,
                message:
                    "trust lock missing or deleted while protected specs or baseline lock exist"
                        .to_owned(),
                fix: "restore .rattle-gate/trust.lock or re-seal via human operator 'archgate trust-lock'",
            },
        );
    }
}

fn verify_baseline_tests_against(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
    approved: Option<&BTreeSet<String>>,
    out: &mut Vec<RattleDiagnostic>,
) {
    for rel in dirty_files {
        if !Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let before = match vcs.ref_file_contents(paths, base_ref, rel) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!("failed to read baseline test file from VCS: {err}"),
                        fix: "ensure VCS baseline is readable before running verification",
                    },
                );
                continue;
            }
        };
        let after = match std::fs::read_to_string(paths.root.join(rel)) {
            Ok(src) => src,
            Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!("failed to read modified test file: {err}"),
                        fix: "restore readable UTF-8 test file before verification",
                    },
                );
                continue;
            }
        };
        check_baseline_tests_removed_or_bypassed(rel, &before, &after, approved, out);
        if !after.is_empty() {
            out.extend(
                crate::graph::rattle_rules::check_baseline_test_monotonicity(rel, &before, &after),
            );
        }
    }
}

fn verify_locked_hashes(root: &Path, lock: &TrustLockDoc, out: &mut Vec<RattleDiagnostic>) {
    for (rel, expected_hash) in &lock.file_hashes {
        match sha256_file_checked(root, &root.join(rel)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!(
                        "locked trust substrate modified (sha256 mismatch on '{rel}')"
                    ),
                    fix: "revert protected file to locked baseline",
                },
            ),
            Err(err) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!("locked trust substrate file invalid or unreadable: {err}"),
                    fix: "restore protected regular file from baseline",
                },
            ),
        }
    }
    for (spec_rel, expected_hash) in &lock.locked_specs {
        match sha256_file_checked(root, &root.join(spec_rel)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: spec_rel,
                    line: 1,
                    message: format!("locked Mermaid spec modified: '{spec_rel}'"),
                    fix: "revert spec or re-verify via human 'spec-lock'",
                },
            ),
            Err(err) => push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: spec_rel,
                    line: 1,
                    message: format!("locked Mermaid spec invalid or deleted: {err}"),
                    fix: "restore regular spec file or re-verify via human 'spec-lock'",
                },
            ),
        }
    }
}

fn verify_dirty_cargo_manifests(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
    out: &mut Vec<RattleDiagnostic>,
) {
    for rel in dirty_files {
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        if !fname.eq_ignore_ascii_case("Cargo.toml") {
            continue;
        }
        let before = match vcs.ref_file_contents(paths, base_ref, rel) {
            Ok(b) => b,
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!(
                            "failed to read baseline Cargo.toml from {base_ref}: {err}"
                        ),
                        fix: "ensure VCS baseline is readable before verification",
                    },
                );
                continue;
            }
        };
        let after = match std::fs::read_to_string(paths.root.join(rel)) {
            Ok(src) => src,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if before.is_some() {
                    push_trust(
                        out,
                        TrustDiag {
                            rule_id: "RG-TRUST-001",
                            file: rel,
                            line: 1,
                            message: "locked Cargo.toml deleted relative to baseline".to_owned(),
                            fix: "restore Cargo.toml from baseline",
                        },
                    );
                }
                continue;
            }
            Err(err) => {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: rel,
                        line: 1,
                        message: format!("failed to read modified Cargo.toml: {err}"),
                        fix: "restore readable UTF-8 Cargo.toml before verification",
                    },
                );
                continue;
            }
        };
        if let Err(err) = check_cargo_toml_lock(before.as_deref(), &after) {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: rel,
                    line: 1,
                    message: format!("locked Cargo.toml sections changed: {err}"),
                    fix: "revert Cargo.toml [lints]/[profile]/target flags",
                },
            );
        }
    }
}

struct TrustDiag<'a> {
    rule_id: &'a str,
    file: &'a str,
    line: usize,
    message: String,
    fix: &'a str,
}

fn push_trust(out: &mut Vec<RattleDiagnostic>, diag: TrustDiag<'_>) {
    out.push(RattleDiagnostic {
        rule_id: diag.rule_id.to_owned(),
        exit_code: RattleExitCode::TrustViolation.code(),
        file: diag.file.to_owned(),
        line: diag.line.max(1),
        col: 1,
        message: diag.message,
        fix: diag.fix.to_owned(),
    });
}

fn check_baseline_tests_removed_or_bypassed(
    rel_path: &str,
    before_src: &str,
    after_src: &str,
    approved: Option<&BTreeSet<String>>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let Ok(before_ast) = syn::parse_file(before_src) else {
        return;
    };
    let Ok(after_ast) = syn::parse_file(after_src) else {
        push_test_diag(
            out,
            rel_path,
            1,
            "failed to parse modified test file (fail-closed)".to_owned(),
            "restore valid Rust syntax in baseline test file",
        );
        return;
    };
    let mut b_tests = BTreeMap::new();
    let mut a_tests = BTreeMap::new();
    collect_test_fns(&before_ast.items, "", &mut b_tests);
    collect_test_fns(&after_ast.items, "", &mut a_tests);

    for (key, b_info) in b_tests {
        let approval_key = format!("{rel_path}::{key}");
        if approved.is_some_and(|set| set.contains(&approval_key)) {
            continue;
        }
        let Some(a_info) = a_tests.get(&key) else {
            push_test_diag(
                out,
                rel_path,
                b_info.line,
                format!("baseline test '{key}' deleted or renamed"),
                "restore baseline test function verbatim",
            );
            continue;
        };
        if a_info.ignored_or_disabled && !b_info.ignored_or_disabled {
            push_test_diag(
                out,
                rel_path,
                a_info.line,
                format!("baseline test '{key}' disabled via #[ignore] or #[cfg(false)]"),
                "remove #[ignore]/#[cfg(false)] from baseline test",
            );
        }
        if a_info.early_bypass && !b_info.early_bypass {
            push_test_diag(
                out,
                rel_path,
                a_info.line,
                format!("baseline test '{key}' bypassed by unconditional early return"),
                "remove early return before test assertions",
            );
        }
    }
}

struct TestMeta {
    line: usize,
    ignored_or_disabled: bool,
    early_bypass: bool,
}

fn collect_test_fns(items: &[Item], mod_prefix: &str, out: &mut BTreeMap<String, TestMeta>) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let next = if mod_prefix.is_empty() {
                        m.ident.to_string()
                    } else {
                        format!("{mod_prefix}::{}", m.ident)
                    };
                    if attrs_disable_test(&m.attrs) {
                        let mut sub = BTreeMap::new();
                        collect_test_fns(inner, &next, &mut sub);
                        for (k, mut v) in sub {
                            v.ignored_or_disabled = true;
                            out.insert(k, v);
                        }
                    } else {
                        collect_test_fns(inner, &next, out);
                    }
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let key = if mod_prefix.is_empty() {
                    f.sig.ident.to_string()
                } else {
                    format!("{mod_prefix}::{}", f.sig.ident)
                };
                let early_bypass = has_early_return_before_assert(&f.block);
                out.insert(
                    key,
                    TestMeta {
                        line: f.sig.span().start().line,
                        ignored_or_disabled: attrs_disable_test(&f.attrs),
                        early_bypass,
                    },
                );
            }
            _ => {}
        }
    }
}

fn has_early_return_before_assert(block: &syn::Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(syn::Expr::Return(_), _) => return true,
            Stmt::Macro(m)
                if m.mac.path.segments.last().is_some_and(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne" | "panic"
                    )
                }) =>
            {
                return false;
            }
            Stmt::Expr(syn::Expr::Macro(m), _)
                if m.mac.path.segments.last().is_some_and(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne" | "panic"
                    )
                }) =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn attrs_disable_test(attrs: &[syn::Attribute]) -> bool {
    if crate::graph::rules::has_ignore_attr(attrs) {
        return true;
    }
    attrs.iter().any(|attr| {
        if attr.path().is_ident("cfg")
            && let Ok(list) = attr.meta.require_list()
        {
            let compact = list.tokens.to_string().replace(' ', "");
            return compact == "false"
                || compact == "any()"
                || compact == "all(unix,windows)"
                || compact == "not(test)";
        }
        false
    })
}

fn push_test_diag(
    out: &mut Vec<RattleDiagnostic>,
    file: &str,
    line: usize,
    message: String,
    fix: &str,
) {
    out.push(RattleDiagnostic {
        rule_id: "RG-TRUST-002".to_owned(),
        exit_code: RattleExitCode::TrustViolation.code(),
        file: file.to_owned(),
        line: line.max(1),
        col: 1,
        message,
        fix: fix.to_owned(),
    });
}

fn check_hostile_env(out: &mut Vec<RattleDiagnostic>) {
    for (key, val) in std::env::vars() {
        let is_rustflags = key == "RUSTFLAGS"
            || key == "CARGO_ENCODED_RUSTFLAGS"
            || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"));
        if is_rustflags {
            let tokens: Vec<&str> = if key == "CARGO_ENCODED_RUSTFLAGS" {
                val.split('\x1f').collect()
            } else {
                val.split_whitespace().collect()
            };
            if tokens.iter().any(|t| is_lint_relaxing_flag(t)) {
                push_trust(
                    out,
                    TrustDiag {
                        rule_id: "RG-TRUST-001",
                        file: "<env>",
                        line: 1,
                        message: format!("hostile lint-relaxing flag detected in {key}"),
                        fix: "unset relaxing RUSTFLAGS before running verification",
                    },
                );
            }
        }
    }
    for key in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if std::env::var(key).is_ok_and(|v| !v.trim().is_empty()) {
            push_trust(
                out,
                TrustDiag {
                    rule_id: "RG-TRUST-001",
                    file: "<env>",
                    line: 1,
                    message: format!("unauthorized compiler wrapper set in {key}"),
                    fix: "unset compiler wrapper environment variable",
                },
            );
        }
    }
}

fn is_lint_relaxing_flag(tok: &str) -> bool {
    tok == "-A"
        || tok == "-W"
        || tok == "--allow"
        || tok.starts_with("--allow=")
        || tok == "--cap-lints"
        || tok.starts_with("--cap-lints=")
        || (tok.starts_with("-A")
            && tok.len() > 2
            && tok.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic))
        || (tok.starts_with("-W")
            && tok.len() > 2
            && tok.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic))
}

fn collect_protected_hashes(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<BTreeMap<String, String>, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in &cfg.trust_boundary().protected_globs {
        let glob = Glob::new(pat).map_err(|err| format!("invalid glob '{pat}': {err}"))?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|err| err.to_string())?;
    let mut out = BTreeMap::new();
    for entry_res in WalkDir::new(root).into_iter().filter_entry(|e| {
        let n = e.file_name();
        !(e.depth() > 0
            && e.file_type().is_dir()
            && (n == ".git" || n == "target" || n == "models"))
    }) {
        let entry =
            entry_res.map_err(|err| format!("walkdir error scanning protected files: {err}"))?;
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let norm = normalize_rel_path(&rel.to_string_lossy());
        if set.is_match(&norm) {
            out.insert(norm, sha256_file_checked(root, entry.path())?);
        }
    }
    Ok(out)
}

fn collect_spec_hashes(
    root: &Path,
    cfg: &RattleGateConfig,
) -> Result<BTreeMap<String, String>, String> {
    let spec_root = root.join(&cfg.mermaid().spec_dir);
    let mut out = BTreeMap::new();
    if !spec_root.is_dir() {
        return Ok(out);
    }
    for entry_res in WalkDir::new(spec_root) {
        let entry = entry_res.map_err(|err| format!("walkdir error scanning specs: {err}"))?;
        let is_mmd = entry
            .path()
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("mmd"));
        if is_mmd
            && (entry.file_type().is_file() || entry.file_type().is_symlink())
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            let norm = normalize_rel_path(&rel.to_string_lossy());
            out.insert(norm, sha256_file_checked(root, entry.path())?);
        }
    }
    Ok(out)
}

pub(in crate::boundary) fn sha256_file_checked(root: &Path, path: &Path) -> Result<String, String> {
    reject_symlink_chain(root, path)?;
    sha256_file(path)
}

fn reject_symlink_chain(root: &Path, abs: &Path) -> Result<(), String> {
    let rel = abs
        .strip_prefix(root)
        .map_err(|_strip_err| format!("path escapes workspace root: {}", abs.display()))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|err| format!("stat {}: {err}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink substitution rejected at {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|err| format!("stat {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink substitution rejected at {}",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(encode_hex(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn blocks_deleted_ignored_and_early_return_baseline_tests() {
        use super::check_baseline_tests_removed_or_bypassed;
        let before =
            "#[test]\nfn alpha() { assert_eq!(1, 1); }\n#[test]\nfn beta() { assert_eq!(2, 2); }\n";
        let after = "#[ignore]\n#[test]\nfn alpha() { return; }\n";
        let mut out = Vec::new();
        check_baseline_tests_removed_or_bypassed("tests/a.rs", before, after, None, &mut out);
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("beta"))
        );
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("disabled"))
        );
        assert!(
            out.iter()
                .any(|d| d.rule_id == "RG-TRUST-002" && d.message.contains("early return"))
        );
    }

    #[test]
    fn trust_lock_enforces_tty_ci_agent_and_config_hardening() {
        use super::seal_trust_substrate_with_tty;
        use crate::compressor::clippy_force::render_snapshot_clippy_toml;
        use crate::policy::{PolicyError, RattleGateConfig, parse_rattle_gate_toml};
        use crate::workspace::{AgentEnv, TerminalMode, WorkspacePaths};
        use std::process::Command;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"tl_tty\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        for args in [
            vec!["init"],
            vec!["config", "user.email", "t@example.com"],
            vec!["config", "user.name", "t"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let st = Command::new("git")
                .args(&args)
                .current_dir(tmp.path())
                .status()
                .unwrap();
            assert!(st.success());
        }
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let cfg = RattleGateConfig::default();
        let non_tty = seal_trust_substrate_with_tty(
            &paths,
            &cfg,
            AgentEnv::new(false),
            TerminalMode::NonInteractive,
            &[],
        )
        .unwrap_err();
        assert!(non_tty.contains("interactive human operator TTY"));
        let agent = seal_trust_substrate_with_tty(
            &paths,
            &cfg,
            AgentEnv::new(true),
            TerminalMode::InteractiveTty,
            &[],
        )
        .unwrap_err();
        assert!(agent.contains("interactive human operator TTY"));
        let relax_err =
            parse_rattle_gate_toml("[trust_boundary]\nreject_env_rustflags_relaxation = false\n")
                .unwrap_err();
        assert!(matches!(relax_err, PolicyError::InvalidPolicy(_)));
        let strict_cfg =
            parse_rattle_gate_toml("[clippy_force]\nallow_unwrap_in_tests = false\n").unwrap();
        assert!(
            render_snapshot_clippy_toml(strict_cfg.clippy_force())
                .contains("allow-unwrap-in-tests = false")
        );
    }
}
