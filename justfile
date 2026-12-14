set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

fast:
    cargo fmt --all -- --check
    cargo clippy --all-targets -- -D warnings
    archgate boundary

verify: fast
    cargo test
    archgate verify
