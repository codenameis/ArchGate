use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::policy::{DEFAULT_MODEL_FILENAME, SlmSidecarCfg};
use crate::workspace::encode_hex;

use super::{LoopbackEndpoint, SlmClientError};

const HEALTH_PROBE_TIMEOUT_MS: u64 = 450;
const STARTUP_WAIT_SECS: u64 = 45;

enum ReadySignal {
    Listening,
    Exited,
}

pub struct SidecarSession {
    owned_child: Option<Child>,
}

impl Drop for SidecarSession {
    fn drop(&mut self) {
        if let Some(mut child) = self.owned_child.take() {
            if let Err(err) = child.kill() {
                let _ignored = err.to_string();
            }
            if let Err(err) = child.wait() {
                let _ignored = err.to_string();
            }
        }
    }
}

pub(super) fn ensure_sidecar_session(
    root: &Path,
    endpoint: &LoopbackEndpoint,
    cfg: &SlmSidecarCfg,
    autostart: bool,
) -> Result<SidecarSession, SlmClientError> {
    if endpoint
        .get_health(Duration::from_millis(HEALTH_PROBE_TIMEOUT_MS))
        .is_ok_and(|code| code == 200)
    {
        return Ok(SidecarSession { owned_child: None });
    }
    if !autostart {
        return Err(SlmClientError::Unreachable(
            "local SLM server is not running on loopback endpoint".to_owned(),
        ));
    }

    let (models_dir, exe_path, gguf_name) = locate_local_sidecar_files(root, cfg)?;
    verify_model_sha256(
        &models_dir,
        &gguf_name,
        cfg.expected_model_sha256.as_deref(),
    )?;

    let host_ip = endpoint.host_ip_str();
    let args = build_llama_server_args(&gguf_name, &host_ip, endpoint.port(), cfg);
    let mut child = Command::new(&exe_path)
        .current_dir(&models_dir)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| SlmClientError::Unreachable(format!("spawn llama-server: {err}")))?;

    let (tx, rx) = mpsc::sync_channel::<ReadySignal>(1);
    spawn_stderr_watcher(&mut child, tx);
    await_sidecar_ready(child, &rx, endpoint)
}

fn build_llama_server_args(
    gguf_name: &str,
    host_ip: &str,
    port: u16,
    cfg: &SlmSidecarCfg,
) -> Vec<String> {
    let ctx_arg = cfg.context_size.clamp(512, 524_288).to_string();
    let budget_arg = cfg.reasoning_budget.clamp(-1, 65_536).to_string();
    let port_arg = port.to_string();
    [
        "-m",
        gguf_name,
        "--alias",
        &cfg.model,
        "--host",
        host_ip,
        "--port",
        &port_arg,
        "--jinja",
        "--reasoning-format",
        "deepseek",
        "--reasoning-budget",
        &budget_arg,
        "-ngl",
        "99",
        "-c",
        &ctx_arg,
        "-np",
        "1",
        "-t",
        "6",
        "-fa",
        "on",
        "-ctk",
        "q8_0",
        "-ctv",
        "q8_0",
        "--temp",
        "0",
        "--top-p",
        "1.0",
        "--seed",
        "42",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn spawn_stderr_watcher(child: &mut Child, tx: mpsc::SyncSender<ReadySignal>) {
    if let Some(stderr) = child.stderr.take() {
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            let mut signaled = false;
            for line in reader.lines().map_while(Result::ok) {
                let lower = line.to_ascii_lowercase();
                if !signaled
                    && (lower.contains("listening on")
                        || lower.contains("server is listening")
                        || lower.contains("all slots are idle"))
                {
                    let _sent = tx.try_send(ReadySignal::Listening);
                    signaled = true;
                }
            }
            if !signaled {
                let _sent = tx.try_send(ReadySignal::Exited);
            }
        });
    }
}

fn await_sidecar_ready(
    mut child: Child,
    rx: &mpsc::Receiver<ReadySignal>,
    endpoint: &LoopbackEndpoint,
) -> Result<SidecarSession, SlmClientError> {
    match rx.recv_timeout(Duration::from_secs(STARTUP_WAIT_SECS)) {
        Ok(ReadySignal::Listening) => {}
        Ok(ReadySignal::Exited) | Err(_) => {
            terminate_child(&mut child);
            return Err(SlmClientError::Unreachable(
                "llama-server failed to become ready within startup budget".to_owned(),
            ));
        }
    }
    if endpoint
        .get_health(Duration::from_secs(2))
        .is_ok_and(|code| code == 200)
    {
        Ok(SidecarSession {
            owned_child: Some(child),
        })
    } else {
        terminate_child(&mut child);
        Err(SlmClientError::Unreachable(
            "llama-server logged ready but /health did not return HTTP 200".to_owned(),
        ))
    }
}

fn terminate_child(child: &mut Child) {
    if let Err(err) = child.kill() {
        let _ignored = err.to_string();
    }
    if let Err(err) = child.wait() {
        let _ignored = err.to_string();
    }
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

fn locate_local_sidecar_files(
    root: &Path,
    cfg: &SlmSidecarCfg,
) -> Result<(PathBuf, PathBuf, String), SlmClientError> {
    let candidates = candidate_models_dirs(root, cfg);
    for models_dir in &candidates {
        let exe = models_dir.join("llama-cpp").join("llama-server.exe");
        let gguf = models_dir.join(DEFAULT_MODEL_FILENAME);
        if exe.is_file() && gguf.is_file() {
            return Ok((models_dir.clone(), exe, DEFAULT_MODEL_FILENAME.to_owned()));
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

fn verify_model_sha256(
    models_dir: &Path,
    gguf_name: &str,
    explicit_expected: Option<&str>,
) -> Result<(), SlmClientError> {
    let expected = explicit_expected
        .map(str::to_owned)
        .or_else(|| read_expected_hash_from_sums(models_dir, gguf_name));
    let Some(expected_hex) = expected else {
        return Err(SlmClientError::Integrity(format!(
            "missing SHA-256 checksum for {gguf_name}; configure expected_model_sha256 or SHA256SUMS.txt"
        )));
    };
    let gguf_path = models_dir.join(gguf_name);
    let mut file = std::fs::File::open(&gguf_path)
        .map_err(|err| SlmClientError::Integrity(format!("open model: {err}")))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)
        .map_err(|err| SlmClientError::Integrity(format!("hash model: {err}")))?;
    let actual_hex = encode_hex(&hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(SlmClientError::Integrity(format!(
            "SHA-256 mismatch for {gguf_name}: expected={expected_hex} actual={actual_hex}"
        )));
    }
    Ok(())
}

fn read_expected_hash_from_sums(models_dir: &Path, gguf_name: &str) -> Option<String> {
    let raw = std::fs::read_to_string(models_dir.join("SHA256SUMS.txt")).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        if name == gguf_name {
            return Some(hash.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn locates_models_via_config_override_and_manifest_fallback() {
        use super::locate_local_sidecar_files;
        use crate::policy::{DEFAULT_MODEL_FILENAME, SlmSidecarCfg};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let custom_dir = tmp.path().join("custom_models");
        let bin_dir = custom_dir.join("llama-cpp");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join("llama-server.exe"), b"exe").unwrap();
        std::fs::write(custom_dir.join(DEFAULT_MODEL_FILENAME), b"gguf").unwrap();

        let cfg = SlmSidecarCfg {
            models_dir: Some("custom_models".to_owned()),
            ..SlmSidecarCfg::default()
        };
        let (found_dir, found_exe, found_gguf) =
            locate_local_sidecar_files(tmp.path(), &cfg).unwrap();
        assert_eq!(found_dir, custom_dir);
        assert_eq!(found_exe, bin_dir.join("llama-server.exe"));
        assert_eq!(found_gguf, DEFAULT_MODEL_FILENAME);

        let fallback_cfg = SlmSidecarCfg::default();
        let manifest_models = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("models");
        if manifest_models.join(DEFAULT_MODEL_FILENAME).is_file()
            && manifest_models
                .join("llama-cpp")
                .join("llama-server.exe")
                .is_file()
        {
            let empty_root = TempDir::new().unwrap();
            let (fb_dir, _, _) =
                locate_local_sidecar_files(empty_root.path(), &fallback_cfg).unwrap();
            assert_eq!(fb_dir, manifest_models);
        }
    }

    #[test]
    fn build_args_includes_reasoning_budget_flag() {
        use super::build_llama_server_args;
        use crate::policy::SlmSidecarCfg;

        let default_args =
            build_llama_server_args("model.gguf", "127.0.0.1", 8091, &SlmSidecarCfg::default());
        assert!(default_args.windows(4).any(|w| w
            == [
                "--reasoning-format",
                "deepseek",
                "--reasoning-budget",
                "384"
            ]));

        for (budget, expected) in [
            (0, "0"),
            (-1, "-1"),
            (-99, "-1"),
            (65_536, "65536"),
            (70_000, "65536"),
        ] {
            let cfg = SlmSidecarCfg {
                reasoning_budget: budget,
                ..SlmSidecarCfg::default()
            };
            let args = build_llama_server_args("model.gguf", "127.0.0.1", 8091, &cfg);
            assert!(
                args.windows(2)
                    .any(|w| w == ["--reasoning-budget", expected])
            );
        }
    }
}
