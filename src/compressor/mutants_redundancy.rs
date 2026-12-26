use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use cargo_metadata::{Metadata, TargetKind};
use syn::Item;
use syn::spanned::Spanned;

use crate::graph::rules::is_test_fn_attr;
use crate::vcs::WorkspaceContext;
use crate::workspace::{
    WorkspacePaths, normalize_rel_path, path_to_slash_string, strip_windows_verbatim_prefix,
    workspace_packages,
};

use super::CompressorError;
use super::mutants::{MutantOutcomeWithKillers, MutantStatus};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AddedTestFn {
    pub(super) file: String,
    pub(super) line: usize,
    pub(super) qualified: String,
    bin_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TestTarget {
    Lib,
    MainBin,
    NamedBin(String),
    Integration(String),
}

pub(super) fn collect_added_tests_in_diff(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    base_ref: &str,
    dirty_files: &BTreeSet<String>,
) -> Result<Vec<AddedTestFn>, CompressorError> {
    let bin_names = index_workspace_bin_names(&paths.root, &ctx.metadata);
    let mut added = Vec::new();
    for rel in dirty_files {
        if !Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let before_src = ctx
            .vcs
            .ref_file_contents(paths, base_ref, rel)?
            .unwrap_or_default();
        let after_path = paths.root.join(rel);
        let after_src = match std::fs::read_to_string(&after_path) {
            Ok(src) => src,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(CompressorError::Io {
                    path: after_path,
                    source,
                });
            }
        };
        let (_, file_prefix) = classify_test_file(rel);
        let before_tests = parse_test_fns(&before_src, &file_prefix);
        let after_tests = parse_test_fns(&after_src, &file_prefix);
        let bin_name = bin_names.get(rel).cloned();
        for (qual, line) in after_tests {
            if !before_tests.contains_key(&qual) {
                added.push(AddedTestFn {
                    file: rel.clone(),
                    line,
                    qualified: qual,
                    bin_name: bin_name.clone(),
                });
            }
        }
    }
    Ok(added)
}

fn index_workspace_bin_names(root: &Path, metadata: &Metadata) -> BTreeMap<String, String> {
    let norm_root = strip_windows_verbatim_prefix(root.to_path_buf());
    let mut map = BTreeMap::new();
    for pkg in workspace_packages(metadata) {
        for target in &pkg.targets {
            if !target.kind.contains(&TargetKind::Bin) {
                continue;
            }
            let src_path =
                strip_windows_verbatim_prefix(target.src_path.as_std_path().to_path_buf());
            let Ok(rel_path) = src_path.strip_prefix(&norm_root) else {
                continue;
            };
            if let Ok(rel_str) = path_to_slash_string(rel_path) {
                map.insert(normalize_rel_path(&rel_str), target.name.clone());
            }
        }
    }
    map
}

pub(super) fn detect_redundant_zero_kill_tests(
    outcomes: &[MutantOutcomeWithKillers],
    added_tests: &[AddedTestFn],
) -> Vec<AddedTestFn> {
    if added_tests.is_empty() {
        return Vec::new();
    }
    let caught: Vec<&MutantOutcomeWithKillers> = outcomes
        .iter()
        .filter(|o| o.outcome.status == MutantStatus::Caught)
        .collect();
    if caught.is_empty()
        || caught
            .iter()
            .all(|o| o.killed_by_tests.iter().all(|k| k.starts_with("unknown::")))
    {
        return Vec::new();
    }
    let mut redundant = Vec::new();
    for test in added_tests {
        let unique_kills = caught
            .iter()
            .filter(|m| {
                m.killed_by_tests.len() == 1
                    && m.killed_by_tests
                        .iter()
                        .next()
                        .is_some_and(|k| killer_matches_test(k, test))
            })
            .count();
        if unique_kills == 0 {
            redundant.push(test.clone());
        }
    }
    redundant
}

fn killer_matches_test(killer: &str, test: &AddedTestFn) -> bool {
    let (target, _) = classify_test_file(&test.file);
    if let Some(rest) = killer.strip_prefix("lib::") {
        return target == TestTarget::Lib && rest == test.qualified;
    }
    if let Some(rest) = killer.strip_prefix("main::") {
        return target == TestTarget::MainBin && rest == test.qualified;
    }
    if let Some(rest) = killer.strip_prefix("bin::") {
        let Some((bin_stem, q)) = rest.split_once("::") else {
            return false;
        };
        return match target {
            TestTarget::NamedBin(ref expected) => {
                let effective = test.bin_name.as_deref().unwrap_or(expected.as_str());
                effective == bin_stem && q == test.qualified
            }
            TestTarget::MainBin => {
                test.bin_name.as_deref() == Some(bin_stem) && q == test.qualified
            }
            TestTarget::Lib | TestTarget::Integration(_) => false,
        };
    }
    if let Some(rest) = killer.strip_prefix("test::") {
        let Some((stem, q)) = rest.split_once("::") else {
            return false;
        };
        return matches!(target, TestTarget::Integration(ref exp) if exp == stem)
            && q == test.qualified;
    }
    false
}

fn classify_test_file(rel: &str) -> (TestTarget, String) {
    let norm = rel.replace('\\', "/");
    if let Some(tail) = norm
        .split_once("/tests/")
        .map(|(_, t)| t)
        .or_else(|| norm.strip_prefix("tests/"))
    {
        let without_ext = tail.strip_suffix(".rs").unwrap_or(tail);
        if let Some((target, rest)) = without_ext.split_once('/') {
            let sub = rest.strip_suffix("/mod").unwrap_or(rest);
            let prefix = if sub == "main" || sub == "mod" {
                String::new()
            } else {
                sub.trim_matches('/').replace('/', "::")
            };
            return (TestTarget::Integration(target.to_owned()), prefix);
        }
        return (
            TestTarget::Integration(without_ext.to_owned()),
            String::new(),
        );
    }
    let after_src = norm
        .split_once("/src/")
        .map(|(_, t)| t)
        .or_else(|| norm.strip_prefix("src/"))
        .unwrap_or(norm.as_str());
    let without_ext = after_src.strip_suffix(".rs").unwrap_or(after_src);
    if without_ext == "main" {
        return (TestTarget::MainBin, String::new());
    }
    if let Some(bin_rest) = without_ext.strip_prefix("bin/") {
        if let Some((bin_name, sub)) = bin_rest.split_once('/') {
            let sub = sub.strip_suffix("/mod").unwrap_or(sub);
            let prefix = if sub == "main" || sub == "mod" {
                String::new()
            } else {
                sub.trim_matches('/').replace('/', "::")
            };
            return (TestTarget::NamedBin(bin_name.to_owned()), prefix);
        }
        return (TestTarget::NamedBin(bin_rest.to_owned()), String::new());
    }
    let stem = without_ext.strip_suffix("/mod").unwrap_or(without_ext);
    let prefix = if stem == "lib" || stem == "mod" {
        String::new()
    } else {
        stem.trim_matches('/').replace('/', "::")
    };
    (TestTarget::Lib, prefix)
}

fn parse_test_fns(src: &str, root_prefix: &str) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    let Ok(ast) = syn::parse_file(src) else {
        return out;
    };
    collect_test_items(&ast.items, root_prefix, &mut out);
    out
}

fn collect_test_items(items: &[Item], prefix: &str, out: &mut BTreeMap<String, usize>) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let next = if prefix.is_empty() {
                        m.ident.to_string()
                    } else {
                        format!("{prefix}::{}", m.ident)
                    };
                    collect_test_items(inner, &next, out);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let short = f.sig.ident.to_string();
                let qual = if prefix.is_empty() {
                    short
                } else {
                    format!("{prefix}::{short}")
                };
                out.insert(qual, f.sig.span().start().line);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn flags_zero_unique_kill_tests_without_false_positive_on_empty_logs() {
        use super::{AddedTestFn, classify_test_file, detect_redundant_zero_kill_tests};
        use crate::compressor::mutants::{MutantOutcome, MutantOutcomeWithKillers, MutantStatus};

        let caught_outcome = |fn_name: &str, killers: &[&str]| MutantOutcomeWithKillers {
            outcome: MutantOutcome {
                file: "src/lib.rs".to_owned(),
                function: fn_name.to_owned(),
                replacement: "0".to_owned(),
                line: 10,
                status: MutantStatus::Caught,
                package: None,
            },
            killed_by_tests: killers.iter().map(|s| (*s).to_owned()).collect(),
        };
        let (_, sub_prefix) = classify_test_file("tests/integration/suite.rs");
        assert_eq!(sub_prefix, "suite");
        let (_, main_prefix) = classify_test_file("tests/integration/main.rs");
        assert_eq!(main_prefix, "");
        let (_, bin_prefix) = classify_test_file("src/bin/cli.rs");
        assert_eq!(bin_prefix, "");

        let mk = |file: &str, line: usize, qualified: &str, bin_name: Option<&str>| AddedTestFn {
            file: file.to_owned(),
            line,
            qualified: qualified.to_owned(),
            bin_name: bin_name.map(str::to_owned),
        };
        let t_unique = mk("tests/integration/suite.rs", 5, "suite::t_unique", None);
        let t_bin = mk("src/bin/cli.rs", 7, "cli_ok", Some("cli"));
        let t_main_steal = mk("src/main.rs", 11, "smoke", Some("app"));
        let t_main_unknown_steal = mk("src/main.rs", 12, "smoke", None);
        let t_main_nextest_ok = mk("src/main.rs", 13, "smoke_ok", Some("app"));
        let t_main_cargo_ok = mk("src/main.rs", 14, "cargo_ok", Some("app"));
        let t_dup = mk("tests/a.rs", 15, "t_dup", None);
        let t_zero = mk("tests/a.rs", 25, "t_zero", None);
        let t_shadow_mod = mk("src/beta.rs", 8, "beta::dup", None);
        let t_shadow_file = mk("tests/b.rs", 9, "inner::ok", None);
        let outcomes = vec![
            caught_outcome("f1", &["test::integration::suite::t_unique"]),
            caught_outcome("f1b", &["bin::cli::cli_ok"]),
            caught_outcome("f1c", &["bin::worker::smoke"]),
            caught_outcome("f1d", &["bin::app::smoke_ok"]),
            caught_outcome("f1e", &["main::cargo_ok"]),
            caught_outcome("f2", &["test::a::t_dup", "test::a::existing_test"]),
            caught_outcome("f3", &["lib::alpha::dup"]),
            caught_outcome("f4", &["test::a::inner::ok"]),
        ];
        let flagged = detect_redundant_zero_kill_tests(
            &outcomes,
            &[
                t_unique,
                t_bin,
                t_main_steal,
                t_main_unknown_steal,
                t_main_nextest_ok,
                t_main_cargo_ok,
                t_dup,
                t_zero,
                t_shadow_mod,
                t_shadow_file,
            ],
        );
        let names: Vec<&str> = flagged.iter().map(|t| t.qualified.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "smoke",
                "smoke",
                "t_dup",
                "t_zero",
                "beta::dup",
                "inner::ok"
            ]
        );

        let unknown_only = vec![caught_outcome("f1", &["unknown::t_dup"])];
        assert_eq!(
            detect_redundant_zero_kill_tests(&unknown_only, &flagged),
            Vec::<AddedTestFn>::new()
        );
    }
}
