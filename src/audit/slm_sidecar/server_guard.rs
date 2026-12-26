use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::policy::SlmSidecarCfg;

use super::model_assets::{
    ResolvedSidecarAssets, locate_local_sidecar_assets, verify_assets_sha256,
};
use super::{LoopbackEndpoint, SlmClientError};

const HEALTH_PROBE_TIMEOUT_MS: u64 = 450;
const STARTUP_WAIT_SECS: u64 = 120;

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

    let assets = locate_local_sidecar_assets(root, cfg)?;
    verify_assets_sha256(&assets, cfg)?;

    let host_ip = endpoint.host_ip_str();
    let args = build_llama_server_args(&assets, &host_ip, endpoint.port(), cfg);
    let mut child = Command::new(&assets.exe_path)
        .current_dir(&assets.models_dir)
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

fn effective_reasoning_budget(raw: i32) -> i32 {
    match raw.cmp(&0) {
        std::cmp::Ordering::Equal => 3_072,
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Greater => raw.clamp(1, 65_536),
    }
}

fn build_llama_server_args(
    assets: &ResolvedSidecarAssets,
    host_ip: &str,
    port: u16,
    cfg: &SlmSidecarCfg,
) -> Vec<String> {
    let ctx_arg = cfg.context_size.clamp(512, 524_288).to_string();
    let budget_arg = effective_reasoning_budget(cfg.reasoning_budget).to_string();
    let port_arg = port.to_string();
    let fit_target_arg = cfg.fit_target_mib.clamp(256, 8_192).to_string();
    let temp_arg = if cfg.temperature == 0.0 {
        "0".to_owned()
    } else {
        format!("{}", cfg.temperature)
    };
    let top_p_arg = if (cfg.top_p - 1.0).abs() < f64::EPSILON {
        "1.0".to_owned()
    } else {
        format!("{}", cfg.top_p)
    };
    let seed_arg = cfg.seed.to_string();
    let mut args = vec!["-m".to_owned(), assets.gguf_rel.clone()];
    if let Some(lora_rel) = &assets.lora_rel {
        args.push("--lora".to_owned());
        args.push(lora_rel.clone());
    }
    let placement: Vec<&str> = if assets.is_sharded_moe {
        vec![
            "--load-mode",
            "mmap",
            "--lazy-mode",
            "on",
            "--fit",
            "on",
            "--fit-target",
            &fit_target_arg,
            "--fit-ctx",
            "8192",
        ]
    } else {
        vec!["-ngl", "99"]
    };
    let fixed = [
        "--alias", &cfg.model, "--host", host_ip, "--port", &port_arg,
    ];
    let tail = [
        "--jinja",
        "--reasoning-format",
        "deepseek",
        "--reasoning-budget",
        &budget_arg,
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
        &temp_arg,
        "--top-p",
        &top_p_arg,
        "--seed",
        &seed_arg,
    ];
    args.extend(
        fixed
            .into_iter()
            .chain(placement)
            .chain(tail)
            .map(str::to_owned),
    );
    args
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

#[cfg(test)]
mod tests {
    #[test]
    fn locates_models_via_config_override_and_manifest_fallback() {
        use super::super::model_assets::locate_local_sidecar_assets;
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
        let assets = locate_local_sidecar_assets(tmp.path(), &cfg).unwrap();
        assert_eq!(assets.models_dir, custom_dir);
        assert_eq!(assets.exe_path, bin_dir.join("llama-server.exe"));
        assert_eq!(assets.gguf_rel, DEFAULT_MODEL_FILENAME);
        assert!(!assets.is_sharded_moe);

        let fallback_cfg = SlmSidecarCfg::default();
        let manifest_models = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("models");
        if manifest_models.join(DEFAULT_MODEL_FILENAME).is_file()
            && manifest_models
                .join("llama-cpp")
                .join("llama-server.exe")
                .is_file()
        {
            let empty_root = TempDir::new().unwrap();
            let fb_assets = locate_local_sidecar_assets(empty_root.path(), &fallback_cfg).unwrap();
            assert_eq!(fb_assets.models_dir, manifest_models);
        }
    }

    #[test]
    fn build_args_enforces_xhigh_budget_for_single_file_model() {
        use super::super::model_assets::ResolvedSidecarAssets;
        use super::build_llama_server_args;
        use crate::policy::SlmSidecarCfg;

        let nanbeige = ResolvedSidecarAssets::single_file("model.gguf");
        let default_args =
            build_llama_server_args(&nanbeige, "127.0.0.1", 8091, &SlmSidecarCfg::default());
        assert!(default_args.windows(4).any(|w| w
            == [
                "--reasoning-format",
                "deepseek",
                "--reasoning-budget",
                "3072"
            ]));
        assert!(default_args.windows(2).any(|w| w == ["-ngl", "99"]));

        for (budget, expected) in [
            (0, "3072"),
            (-1, "-1"),
            (-99, "-1"),
            (65_536, "65536"),
            (70_000, "65536"),
        ] {
            let cfg = SlmSidecarCfg {
                reasoning_budget: budget,
                ..SlmSidecarCfg::default()
            };
            let args = build_llama_server_args(&nanbeige, "127.0.0.1", 8091, &cfg);
            assert!(
                args.windows(2)
                    .any(|w| w == ["--reasoning-budget", expected])
            );
        }
    }

    #[test]
    fn locates_qwen4_multishard_lora_verifies_sha256_and_uses_fit() {
        use super::super::model_assets::{locate_local_sidecar_assets, verify_assets_sha256};
        use super::build_llama_server_args;
        use crate::policy::{
            DEFAULT_QWEN4_LORA_FILENAME, DEFAULT_QWEN4_MODEL_FILENAME, SlmSidecarCfg,
        };
        use crate::workspace::encode_hex;
        use sha2::{Digest, Sha256};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("models");
        let qdir = mdir.join("qwen4-opencode");
        std::fs::create_dir_all(mdir.join("llama-cpp")).unwrap();
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::write(mdir.join("llama-cpp/llama-server.exe"), b"exe").unwrap();
        let s1 = b"shard1";
        let s2 = b"shard2";
        let lr = b"lora";
        std::fs::write(mdir.join(DEFAULT_QWEN4_MODEL_FILENAME), s1).unwrap();
        let s2_rel = "qwen4-opencode/Qwen4-35B-A3B-UD-Q3_K_XL-00002-of-00002.gguf";
        std::fs::write(mdir.join(s2_rel), s2).unwrap();
        std::fs::write(mdir.join(DEFAULT_QWEN4_LORA_FILENAME), lr).unwrap();
        let h = |b: &[u8]| encode_hex(&Sha256::digest(b));
        let sums = format!(
            "{}  Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf\n{}  Qwen4-35B-A3B-UD-Q3_K_XL-00002-of-00002.gguf\n{}  Qwen4-35B-A3B-opencode-adapted-lora-F16.gguf\n",
            h(s1),
            h(s2),
            h(lr)
        );
        std::fs::write(qdir.join("SHA256SUMS.txt"), sums).unwrap();

        let cfg = SlmSidecarCfg::default();
        let qassets = locate_local_sidecar_assets(tmp.path(), &cfg).unwrap();
        assert!(qassets.is_sharded_moe);
        assert_eq!(qassets.extra_shards(), &[s2_rel]);
        assert_eq!(
            qassets.lora_rel.as_deref(),
            Some(DEFAULT_QWEN4_LORA_FILENAME)
        );
        verify_assets_sha256(&qassets, &cfg).unwrap();

        let qargs = build_llama_server_args(&qassets, "127.0.0.1", 8091, &cfg);
        assert!(qargs.windows(2).any(|w| w == ["--fit", "on"]));
        assert!(qargs.windows(2).any(|w| w == ["--lazy-mode", "on"]));
        assert!(
            qargs
                .windows(2)
                .any(|w| w == ["--lora", DEFAULT_QWEN4_LORA_FILENAME])
        );
        assert!(!qargs.contains(&"-ot".to_owned()));

        std::fs::write(mdir.join(s2_rel), b"tampered").unwrap();
        assert!(verify_assets_sha256(&qassets, &cfg).is_err());
    }
}
