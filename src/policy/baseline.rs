use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const BASELINE_VERSION: u32 = 2;

const fn default_baseline_version() -> u32 {
    BASELINE_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditBaselineSection {
    #[serde(default, deserialize_with = "deserialize_audit_counts")]
    pub fingerprints: BTreeMap<String, usize>,
}

fn deserialize_audit_counts<'de, D>(deserializer: D) -> Result<BTreeMap<String, usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawAuditCounts {
        Map(BTreeMap<String, usize>),
        Set(Vec<String>),
    }

    match RawAuditCounts::deserialize(deserializer)? {
        RawAuditCounts::Map(map) => Ok(map),
        RawAuditCounts::Set(items) => {
            let mut map = BTreeMap::new();
            for fp in items {
                *map.entry(fp).or_insert(0) += 1;
            }
            Ok(map)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDoc {
    #[serde(default = "default_baseline_version")]
    pub version: u32,
    #[serde(default)]
    pub boundary: BTreeMap<String, usize>,
    #[serde(default)]
    pub audit: AuditBaselineSection,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fingerprints: BTreeSet<String>,
}

impl Default for BaselineDoc {
    fn default() -> Self {
        Self {
            version: BASELINE_VERSION,
            boundary: BTreeMap::new(),
            audit: AuditBaselineSection::default(),
            fingerprints: BTreeSet::new(),
        }
    }
}

impl BaselineDoc {
    #[must_use]
    pub fn effective_audit_counts(&self) -> BTreeMap<String, usize> {
        let mut combined = self.audit.fingerprints.clone();
        for fp in &self.fingerprints {
            combined.entry(fp.clone()).or_insert(1);
        }
        combined
    }

    #[must_use]
    pub fn has_grandfathered_banned_file(&self, rel_path: &str) -> bool {
        let key = boundary_key("ARCH-001", "banned_filename", rel_path);
        self.boundary.get(&key).copied().unwrap_or(0) >= 1
    }

    #[must_use]
    pub fn allows_next(&self, key: Option<&str>, seen: &mut BTreeMap<String, usize>) -> bool {
        let Some(key_str) = key else {
            return false;
        };
        let max_allowed = self.boundary.get(key_str).copied().unwrap_or(0);
        let count = seen.entry(key_str.to_owned()).or_insert(0);
        *count += 1;
        *count <= max_allowed
    }

    pub fn merge_boundary(&mut self, boundary: BTreeMap<String, usize>) {
        let legacy = std::mem::take(&mut self.fingerprints);
        for fp in legacy {
            self.audit.fingerprints.entry(fp).or_insert(1);
        }
        self.version = BASELINE_VERSION;
        self.boundary = boundary;
    }

    pub fn merge_audit(&mut self, fingerprints: BTreeMap<String, usize>) {
        self.version = BASELINE_VERSION;
        self.audit.fingerprints = fingerprints;
        self.fingerprints.clear();
    }
}

#[must_use]
pub fn boundary_key(rule_id: &str, subkind: &str, rel_path: &str) -> String {
    let norm = normalize_rel_slash(rel_path);
    format!("{rule_id}:{subkind}::{norm}")
}

#[must_use]
pub fn boundary_cycle_key(members: &[String]) -> String {
    let mut sorted = members.to_vec();
    sorted.sort();
    sorted.dedup();
    format!("ARCH-002:cycle:{}", sorted.join(","))
}

#[must_use]
pub fn build_boundary_counts<'a>(
    keys: impl IntoIterator<Item = Option<&'a str>>,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for key in keys.into_iter().flatten() {
        *counts.entry(key.to_owned()).or_insert(0) += 1;
    }
    counts
}

fn normalize_rel_slash(rel_path: &str) -> String {
    let mut normalized = rel_path.replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_owned();
    }
    normalized
}

#[cfg(test)]
mod tests {
    #[test]
    fn baseline_doc_merges_sections_and_never_exempts_unkeyed_diagnostics() {
        use super::{BaselineDoc, boundary_cycle_key, boundary_key, build_boundary_counts};
        use std::collections::BTreeMap;

        let key = boundary_key("ARCH-001", "allow:dead_code", "src/legacy.rs");
        let counts = build_boundary_counts([Some(key.as_str()), None]);
        assert_eq!(counts.len(), 1);
        assert_eq!(
            counts.get("ARCH-001:allow:dead_code::src/legacy.rs"),
            Some(&1)
        );

        let mut doc = BaselineDoc::default();
        doc.merge_boundary(counts);
        doc.merge_audit(BTreeMap::from([("COH-004:src/x.rs:gpu".to_owned(), 1)]));
        assert_eq!(doc.boundary.len(), 1);
        assert_eq!(
            doc.effective_audit_counts().get("COH-004:src/x.rs:gpu"),
            Some(&1)
        );

        let legacy_arr: BaselineDoc = serde_json::from_str(
            r#"{"version":2,"boundary":{},"audit":{"fingerprints":["a","a"]}}"#,
        )
        .unwrap();
        assert_eq!(legacy_arr.effective_audit_counts().get("a"), Some(&2));

        let mut seen = BTreeMap::new();
        assert!(doc.allows_next(Some(&key), &mut seen));
        assert!(!doc.allows_next(Some(&key), &mut seen));
        assert!(!doc.allows_next(None, &mut seen));
        assert_eq!(
            boundary_cycle_key(&["b".to_owned(), "a".to_owned()]),
            "ARCH-002:cycle:a,b"
        );
    }
}
