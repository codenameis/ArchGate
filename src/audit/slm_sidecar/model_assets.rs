use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::policy::{
    DEFAULT_GPT_OSS_MODEL_FILENAME, DEFAULT_MODEL_FILENAME, DEFAULT_QWEN4_LORA_FILENAME,
    DEFAULT_QWEN4_MODEL_FILENAME, DEFAULT_QWEN36_OPUS_MODEL_FILENAME, SlmSidecarCfg,
    normalize_rel_path,
};
use crate::workspace::encode_hex;

use super::SlmClientError;

const SHA256_BUF_BYTES: usize = 1_048_576;

pub(super) struct ResolvedSidecarAssets {
    pub(super) models_dir: PathBuf,
    pub(super) exe_path: PathBuf,
    pub(super) gguf_rel: String,
    extra_shards: Vec<String>,
    pub(super) lora_rel: Option<String>,
    pub(super) is_sharded_moe: bool,
}

impl ResolvedSidecarAssets {
    pub(super) fn is_gpt_oss(&self) -> bool {
        is_gpt_oss_path(&self.gguf_rel)
    }

    pub(super) fn is_qwen36_moe(&self) -> bool {
        is_qwen36_path(&self.gguf_rel)
    }
}

#[cfg(test)]
impl ResolvedSidecarAssets {
    pub(super) fn single_file(gguf_rel: &str) -> Self {
        Self {
            models_dir: PathBuf::from("."),
            exe_path: PathBuf::from("llama-server.exe"),
            gguf_rel: gguf_rel.to_owned(),
            extra_shards: Vec::new(),
            lora_rel: None,
            is_sharded_moe: false,
        }
    }

    pub(super) fn extra_shards(&self) -> &[String] {
        &self.extra_shards
    }
}

pub(super) fn locate_local_sidecar_assets(
    root: &Path,
    cfg: &SlmSidecarCfg,
) -> Result<ResolvedSidecarAssets, SlmClientError> {
    let candidates = candidate_models_dirs(root, cfg);
    for models_dir in &candidates {
        let exe = models_dir.join("llama-cpp").join("llama-server.exe");
        if !exe.is_file() {
            continue;
        }
        if let Some(assets) = try_resolve_in_dir(models_dir, exe, cfg)? {
            return Ok(assets);
        }
    }
    let searched = candidates
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    Err(SlmClientError::Unreachable(format!(
        "missing local sidecar binaries; searched: {searched}"
    )))
}

pub(super) fn verify_assets_sha256(
    assets: &ResolvedSidecarAssets,
    cfg: &SlmSidecarCfg,
) -> Result<(), SlmClientError> {
    verify_file_sha256(
        &assets.models_dir,
        &assets.gguf_rel,
        cfg.expected_model_sha256.as_deref(),
    )?;
    for shard in &assets.extra_shards {
        verify_file_sha256(&assets.models_dir, shard, None)?;
    }
    if let Some(lora) = assets.lora_rel.as_deref() {
        verify_file_sha256(
            &assets.models_dir,
            lora,
            cfg.expected_lora_sha256.as_deref(),
        )?;
    }
    Ok(())
}

fn candidate_models_dirs(root: &Path, cfg: &SlmSidecarCfg) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(configured) = cfg.models_dir.as_deref().map(str::trim)
        && !configured.is_empty()
    {
        let p = PathBuf::from(configured);
        dirs.push(if p.is_relative() { root.join(p) } else { p });
    }
    if let Some(env_dir) = std::env::var_os("ARCHGATE_MODELS_DIR")
        && !env_dir.is_empty()
    {
        dirs.push(PathBuf::from(env_dir));
    }
    dirs.push(root.join("models"));
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        dirs.push(PathBuf::from(home).join(".archgate").join("models"));
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(8) {
            dirs.push(ancestor.join("models"));
        }
    }
    dirs
}

fn try_resolve_in_dir(
    models_dir: &Path,
    exe_path: PathBuf,
    cfg: &SlmSidecarCfg,
) -> Result<Option<ResolvedSidecarAssets>, SlmClientError> {
    if let Some(explicit_raw) = cfg.model_filename.as_deref().map(str::trim)
        && !explicit_raw.is_empty()
    {
        let rel = normalize_rel_path(explicit_raw);
        if !models_dir.join(&rel).is_file() {
            return Ok(None);
        }
        let extra_shards = discover_sibling_shards(models_dir, &rel)?;
        let lora_rel = resolve_optional_lora(models_dir, cfg, false)?;
        let is_sharded_moe = !extra_shards.is_empty()
            || is_qwen36_path(&rel)
            || is_gpt_oss_path(&rel)
            || rel.to_ascii_lowercase().contains("qwen4");
        return Ok(Some(ResolvedSidecarAssets {
            models_dir: models_dir.to_path_buf(),
            exe_path,
            gguf_rel: rel,
            extra_shards,
            lora_rel,
            is_sharded_moe,
        }));
    }

    if models_dir
        .join(DEFAULT_QWEN36_OPUS_MODEL_FILENAME)
        .is_file()
    {
        let extra_shards = discover_sibling_shards(models_dir, DEFAULT_QWEN36_OPUS_MODEL_FILENAME)?;
        let lora_rel = resolve_optional_lora(models_dir, cfg, false)?;
        return Ok(Some(ResolvedSidecarAssets {
            models_dir: models_dir.to_path_buf(),
            exe_path,
            gguf_rel: DEFAULT_QWEN36_OPUS_MODEL_FILENAME.to_owned(),
            extra_shards,
            lora_rel,
            is_sharded_moe: true,
        }));
    }

    if models_dir.join(DEFAULT_GPT_OSS_MODEL_FILENAME).is_file() {
        let extra_shards = discover_sibling_shards(models_dir, DEFAULT_GPT_OSS_MODEL_FILENAME)?;
        let lora_rel = resolve_optional_lora(models_dir, cfg, false)?;
        return Ok(Some(ResolvedSidecarAssets {
            models_dir: models_dir.to_path_buf(),
            exe_path,
            gguf_rel: DEFAULT_GPT_OSS_MODEL_FILENAME.to_owned(),
            extra_shards,
            lora_rel,
            is_sharded_moe: true,
        }));
    }

    if models_dir.join(DEFAULT_QWEN4_MODEL_FILENAME).is_file() {
        let extra_shards = discover_sibling_shards(models_dir, DEFAULT_QWEN4_MODEL_FILENAME)?;
        let lora_rel = resolve_optional_lora(models_dir, cfg, true)?;
        return Ok(Some(ResolvedSidecarAssets {
            models_dir: models_dir.to_path_buf(),
            exe_path,
            gguf_rel: DEFAULT_QWEN4_MODEL_FILENAME.to_owned(),
            extra_shards,
            lora_rel,
            is_sharded_moe: true,
        }));
    }

    if models_dir.join(DEFAULT_MODEL_FILENAME).is_file() {
        let lora_rel = resolve_optional_lora(models_dir, cfg, false)?;
        return Ok(Some(ResolvedSidecarAssets {
            models_dir: models_dir.to_path_buf(),
            exe_path,
            gguf_rel: DEFAULT_MODEL_FILENAME.to_owned(),
            extra_shards: Vec::new(),
            lora_rel,
            is_sharded_moe: false,
        }));
    }

    Ok(None)
}

fn is_gpt_oss_path(rel: &str) -> bool {
    rel.to_ascii_lowercase().contains("gpt-oss")
}

fn is_qwen36_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("qwen3.6")
        || lower.contains("qwen36")
        || lower.contains("qwen3.5")
        || lower.contains("qwen35")
}

fn resolve_optional_lora(
    models_dir: &Path,
    cfg: &SlmSidecarCfg,
    default_qwen4_lora: bool,
) -> Result<Option<String>, SlmClientError> {
    if let Some(explicit_raw) = cfg.lora_filename.as_deref().map(str::trim)
        && !explicit_raw.is_empty()
    {
        let rel = normalize_rel_path(explicit_raw);
        if !models_dir.join(&rel).is_file() {
            return Err(SlmClientError::Integrity(format!(
                "configured LoRA file not found: {rel}"
            )));
        }
        return Ok(Some(rel));
    }
    if default_qwen4_lora && models_dir.join(DEFAULT_QWEN4_LORA_FILENAME).is_file() {
        return Ok(Some(DEFAULT_QWEN4_LORA_FILENAME.to_owned()));
    }
    Ok(None)
}

fn discover_sibling_shards(
    models_dir: &Path,
    gguf_rel: &str,
) -> Result<Vec<String>, SlmClientError> {
    let Some(no_ext) = gguf_rel.strip_suffix(".gguf") else {
        return Ok(Vec::new());
    };
    let Some((prefix_and_idx, total_str)) = no_ext.rsplit_once("-of-") else {
        return Ok(Vec::new());
    };
    let Some((stem, idx_str)) = prefix_and_idx.rsplit_once('-') else {
        return Ok(Vec::new());
    };
    let width = total_str.len();
    if width == 0
        || idx_str.len() != width
        || !idx_str.bytes().all(|b| b.is_ascii_digit())
        || !total_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(Vec::new());
    }
    let Ok(first_idx) = idx_str.parse::<usize>() else {
        return Ok(Vec::new());
    };
    let Ok(total_shards) = total_str.parse::<usize>() else {
        return Ok(Vec::new());
    };
    if first_idx != 1 || total_shards <= 1 {
        return Ok(Vec::new());
    }
    let mut shards = Vec::with_capacity(total_shards - 1);
    for shard_idx in 2..=total_shards {
        let shard_rel = format!("{stem}-{shard_idx:0width$}-of-{total_str}.gguf");
        if !models_dir.join(&shard_rel).is_file() {
            return Err(SlmClientError::Integrity(format!(
                "missing sibling GGUF shard: {shard_rel}"
            )));
        }
        shards.push(shard_rel);
    }
    Ok(shards)
}

fn verify_file_sha256(
    models_dir: &Path,
    rel_path: &str,
    explicit_expected: Option<&str>,
) -> Result<(), SlmClientError> {
    let expected = explicit_expected
        .map(str::to_owned)
        .or_else(|| read_expected_hash_from_sums(models_dir, rel_path));
    let Some(expected_hex) = expected else {
        return Err(SlmClientError::Integrity(format!(
            "missing SHA-256 checksum for {rel_path}; configure expected checksum or SHA256SUMS.txt"
        )));
    };
    let full_path = models_dir.join(rel_path);
    let mut file = std::fs::File::open(&full_path)
        .map_err(|err| SlmClientError::Integrity(format!("open {rel_path}: {err}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; SHA256_BUF_BYTES];
    loop {
        let read_n = file
            .read(&mut buf)
            .map_err(|err| SlmClientError::Integrity(format!("hash {rel_path}: {err}")))?;
        if read_n == 0 {
            break;
        }
        hasher.update(buf.get(..read_n).unwrap_or(&[]));
    }
    let actual_hex = encode_hex(&hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(SlmClientError::Integrity(format!(
            "SHA-256 mismatch for {rel_path}: expected={expected_hex} actual={actual_hex}"
        )));
    }
    Ok(())
}

fn read_expected_hash_from_sums(models_dir: &Path, rel_path: &str) -> Option<String> {
    let norm = normalize_rel_path(rel_path);
    let file_name = Path::new(&norm).file_name()?.to_string_lossy().into_owned();
    let parent_sums = Path::new(&norm)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| models_dir.join(p).join("SHA256SUMS.txt"));
    if let Some(sums_path) = parent_sums
        && let Some(hash) = lookup_hash_in_file(&sums_path, &file_name, &norm)
    {
        return Some(hash);
    }
    lookup_hash_in_file(&models_dir.join("SHA256SUMS.txt"), &norm, &file_name)
}

fn lookup_hash_in_file(sums_path: &Path, primary_key: &str, secondary_key: &str) -> Option<String> {
    let raw = std::fs::read_to_string(sums_path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = normalize_rel_path(parts.next()?);
        if name == primary_key || name == secondary_key {
            return Some(hash.to_owned());
        }
    }
    None
}
