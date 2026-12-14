use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};
use tempfile::TempDir;

use archgate::workspace::encode_hex;

pub(crate) fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(full, content).unwrap();
}

pub(crate) fn run_git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=ArchGate Test",
            "-c",
            "user.email=test@archgate.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(crate) fn file_sha256(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    encode_hex(&Sha256::digest(&bytes))
}

pub(crate) fn make_temp_crate(name: &str, files: &[(&str, &str)]) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let manifest =
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    write_file(tmp.path(), "Cargo.toml", &manifest);
    for &(rel, body) in files {
        write_file(tmp.path(), rel, body);
    }
    tmp
}
