#![cfg(test)]

#[test]
fn integration_harness_bootstrapped() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(manifest_dir.join("Cargo.toml").is_file());
}
