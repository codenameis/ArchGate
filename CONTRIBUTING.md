# Contributing to ArchGate

Thank you for contributing to ArchGate. Because ArchGate enforces strict architectural and verification rules on Rust repositories, it holds itself to the exact same invariants via CI and self-dogfooding.

## Core Invariants

1. **5-Zone Unidirectional DAG ([boundaries.toml](boundaries.toml)):**
   - `L0_core`: `policy`, `workspace`
   - `L1_syntax_vcs`: `vcs`, `graph` (no intra-zone cross-component imports)
   - `L2_engines`: `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` (no intra-zone cross-component imports)
   - `L3a_analysis`: `cohesion`, `audit` (`audit -> cohesion` only; never `cohesion -> audit`)
   - `L3b_shell`: `cli`, `main`
2. **File & Module Hygiene:**
   - Keep every `.rs` file `<= 450` LOC using Edition 2024 parent-child submodules (`src/foo.rs` + `src/foo/bar.rs`).
   - **Zero `mod.rs`** and **zero horizontal utility dumps** (`types.rs`, `errors.rs`, `traits.rs`, `constants.rs`, `utils.rs`, `helpers.rs`, `misc.rs`, `manager.rs`).
3. **Hardened Rust Lints ([Cargo.toml](Cargo.toml)):**
   - `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, `allow_attributes = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`.
   - Never weaken tests, add `#[allow(...)]`, or call `std::env::set_var` / `remove_var` (inject `AgentEnv` or child-process `Command::env` instead).
4. **Zero LLM / Zero Network / Zero `build.rs`:**
   - Keep all checks deterministic and free of `build.rs` scripts or runtime network access.

## Local Verification Before Opening a PR

Install Rust (`>= 1.100.1`) and the companion tools (`cargo install --locked just ast-grep cargo-nextest cargo-deny && rustup component add rust-analyzer`), then run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast
cargo test --doc --workspace
ast-grep scan
cargo deny check
```

Then build and self-dogfood the release binary against the repository itself:

```bash
cargo build --release --locked
./target/release/archgate --root . boundary --full
./target/release/archgate --root . fast --workspace
./target/release/archgate --root . verify --workspace
./target/release/archgate --root . audit --full-repo --scip auto --format agent
```

All commands must exit with code `0`, and `audit --format agent` must return zero `cohesion`, `shotgun`, and `hygiene` findings.
