use std::collections::BTreeMap;
use std::path::Path;

use globset::{Glob, GlobSetBuilder};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::policy::{RattleDiagnostic, RattleGateConfig, normalize_rel_path};
use crate::workspace::encode_hex;

use super::{TrustDiag, push_trust};

pub(super) fn check_hostile_env(out: &mut Vec<RattleDiagnostic>) {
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

pub(super) fn collect_protected_hashes(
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

pub(super) fn collect_spec_hashes(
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
