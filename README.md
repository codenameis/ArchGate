# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**A zero-LLM, zero-network, fail-closed verification harness and static architecture orchestrator for Rust Edition 2024 workspaces.**

ArchGate moves structural architecture enforcement, dependency-layer checks, hook-based edit/command guards, and compiler/test diagnostics out of probabilistic LLM context windows into a single native binary (`6.65 MB` stripped release build).

- **Edition:** Rust 2024 (`rustc >= 1.85`)
- **Runtime Dependencies:** Zero LLM calls, zero network access, zero `build.rs`
- **License:** `MIT OR Apache-2.0`

---

## Why ArchGate

LLM coding agents typically verify Rust repositories in one of two ways: reading full source trees under prose review skills, or ingesting verbose JSON/compiler streams from Cargo tools. Both burn tens of thousands of tokens per iteration and still miss structural drift, test-tampering, or fake assertions.

ArchGate compiles those checks into deterministic AST (`syn`), graph (`petgraph`), SCIP (`rust-analyzer`), VCS, and 1-shot diagnostic compression pipelines:

1. **Pre-execution containment:** `pre-edit` and `pre-cmd` hooks validate edits in memory before files or repository state change.
2. **Causal signal compression:** Passing gates emit `OK\n` (**3 bytes**); failing runs write full raw logs to `.archgate/last_fail.log` and print capped 1-shot diagnostics.
3. **Honest degradation:** Missing optional external binaries (`ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`) are explicitly recorded in `skipped` instead of guessed with heuristics.

---

## Token & Context Benchmark

Measured directly on the ArchGate codebase itself (`53` source files / `15,210` LOC / `473,758` UTF-8 bytes in `src/`; `67` files / `18,689` LOC / `593,484` bytes across `src/` + `tests/`), with all external tools active (`rustc 1.100.1`, `clippy`, `rust-analyzer 1.100.1`, `cargo-nextest 0.9.152`, `ast-grep 0.51.4`, `cargo-deny 0.22.3`).

> **Token Estimation Note:** Following standard English/code tokenizer heuristics (~4 UTF-8 bytes per token), `Est. Tokens = ceil(Bytes / 4)`. All byte counts measure combined UTF-8 `stdout + stderr`.

### Clean-Run Verification Comparison

| Workflow | Skill-Only / Raw Tooling Baseline | Baseline Bytes (`Est. Tokens`) | ArchGate Command(s) | ArchGate Bytes (`Est. Tokens`) | Reduction |
| :--- | :--- | ---: | :--- | ---: | ---: |
| **Architecture & Cohesion Audit** | Full `src/**/*.rs` LLM context read (`53` files) | `473,758 B` (`~118,440 tok`) | `archgate boundary --full` + `archgate audit --full-repo --scip on` | `3 B + 127 B = 130 B` (`~33 tok`) | **99.97%** |
| **Architecture & Test Suite Audit** | Full `src/` + `tests/` LLM context read (`67` files) | `593,484 B` (`~148,371 tok`) | `archgate boundary --full` + `archgate audit --full-repo --scip on` | `130 B` (`~33 tok`) | **99.98%** |
| **Fast Feedback Gate** | `cargo clippy --workspace --all-targets --message-format=json -- -D warnings` | `89,384 B` (`~22,346 tok`) | `archgate fast --workspace` | `3 B` (`~1 tok`) | **>99.99%** |
| **Full Test & Doc Gate** | `clippy` JSON (`89,384 B`) + `cargo nextest run` (`10,043 B`) + `cargo doc` JSON (`86,651 B`) | `186,078 B` (`~46,520 tok`) | `archgate verify --workspace` | `3 B` (`~1 tok`) | **>99.99%** |
| **Full Repo Review + Verify Cycle** | `src/**/*.rs` (`473,758 B`) + Raw `clippy` + `nextest` + `doc` JSON (`186,078 B`) | `659,836 B` (`~164,959 tok`) | `boundary --full` (`3 B`) + `verify --workspace` (`3 B`) + `audit --full-repo --scip on` (`127 B`) | `133 B` (`~34 tok`) | **99.98%** |

### Failure-Path Signal Compression (Pre-Remediation Dogfooding)

When issues exist, ArchGate caps terminal output and spills raw logs to `.archgate/last_fail.log`:

| Scenario (Observed Pre-Fix) | Raw / Uncompressed Output | ArchGate Output | Reduction |
| :--- | :--- | :--- | ---: |
| **Supply-Chain License Failure** | `cargo deny check` default stderr: `79,926 B` (`~19,982 tok`) | `archgate deny`: `55 B` (`~14 tok`, raw in `.archgate/last_fail.log`) | **99.93%** |
| **27 SCIP Audit Findings** | Full `src/**/*.rs` review context: `473,758 B` (`~118,440 tok`) | `archgate audit --full-repo --scip on` JSON (`17` cohesion + `10` hygiene): `5,727 B` (`~1,432 tok`) | **98.79%** |

<details>
<summary>Reproducible Benchmark Commands (PowerShell)</summary>

```powershell
# Baseline code surface & raw Cargo outputs
cargo clippy --workspace --all-targets --message-format=json -- -D warnings
cargo nextest run --workspace --no-fail-fast
cargo doc --no-deps --message-format=json -p archgate

# ArchGate release pipeline
.\target\release\archgate.exe --root . boundary --full
.\target\release\archgate.exe --root . fast --workspace
.\target\release\archgate.exe --root . verify --workspace
.\target\release\archgate.exe --root . audit --full-repo --scip on --format agent
```

</details>

---

## Architecture

ArchGate enforces its own **5-Zone unidirectional DAG** declared in [boundaries.toml](boundaries.toml), with `allow_intra_zone = false` in syntax/engine layers and Edition 2024 parent-child submodule organization (all `.rs` files capped `<= 450` LOC, zero `mod.rs`, zero horizontal utility dumps).

| Zone | Modules | `allow_depends_on` | `allow_intra_zone` | Primary Responsibility |
| :--- | :--- | :--- | :---: | :--- |
| **L0_core** | `policy`, `workspace` | `[]` | `true` | Policy parsing, zero-config synthesis, pre-edit reconstruction, path jail, processless Git OID/SHA-256 |
| **L1_syntax_vcs** | `vcs`, `graph` | `L0_core` | `false` | Isolated temp-index Git/No-Git diffs, dynamic `FileRole` graph, AST test-lock/Ironclad/shattering rules |
| **L2_engines** | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | `false` | Hook gates, architecture/cycle/DDD checks, 1-shot diagnostic compressor, SCIP decoder, template bundler |
| **L3a_analysis** | `cohesion`, `audit` | `L0_core`, `L1_syntax_vcs`, `L2_engines` | `true` (`audit -> cohesion`) | `COH-001..004` cohesion engines, shotgun-surgery churn/hot-fn correlation, hygiene, baseline ratchet |
| **L3b_shell** | `cli`, `main` | `L0_core` .. `L3a_analysis` | `true` | CLI parsing (`clap`), `BufWriter` I/O, fast-path hook routing, composite command pipelines |

---

## Quick Start

### Installation

#### Prebuilt Release Binary (Recommended)

Prebuilt stripped binaries (`x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/codenameis/ArchGate/releases).

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex
```

Or run locally with companion tools (`-WithTools` installs `just`, `ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`):

```powershell
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh
```

Or build/install companion tools via the installer flags:

```bash
sh scripts/install.sh --with-tools
```

#### Build from Source (Rust `>= 1.85`, Edition 2024)

```bash
# Directly from GitHub
cargo install --locked --git https://github.com/codenameis/ArchGate

# Or from a local checkout
cargo install --locked --path .
```

Optional companion binaries integrated automatically when present on `PATH`:

```bash
cargo install --locked just ast-grep cargo-nextest cargo-mutants cargo-deny
rustup component add rust-analyzer
```

### Typical Workflow

```bash
# 1. Scaffold 17 token-slim harness configs (safe by default; preserves existing files)
archgate init

# 2. Enforce architecture, cycle, DDD, Ironclad AST, and diff locks
archgate boundary --full

# 3. Run boundary + fmt + clippy JSON + ast-grep (3-byte OK\n on pass)
archgate fast --workspace

# 4. Run fast + nextest/cargo test + doctests + cargo doc -D warnings + issue verified receipt
archgate verify --workspace

# 5. Run cohesion, shotgun-surgery, and visibility/hygiene audit
archgate audit --full-repo --scip auto --format agent
```

Zero-config fallback works automatically on Rust crates without `boundaries.toml` or `.git` (synthesizing `application` vs `app_shell` zones from `cargo metadata` and using `.archgate/state.json` snapshots when initialized). Explicit `--config <FILE>` fails closed immediately if missing.

---

## Command Reference

### Global Flags

- `--root <DIR>`: Target workspace root (defaults to `.`)
- `--config <FILE>`: Explicit `boundaries.toml` path (fails with exit code `1` if absent)
- `--offline`: Injects `--offline --locked` into Cargo/Nextest/Doc, `--offline` before `cargo deny check`, and `CARGO_NET_OFFLINE=true` into `rust-analyzer`

### Subcommands

| Subcommand | Key Flags | Purpose & Output Contract |
| :--- | :--- | :--- |
| `init` | `--check`, `--dry-run`, `--force`, `--toolchain <VER>` | Deploys 17 embedded harness templates (`--check` normalizes CRLF/LF; exits `1` on drift) |
| `boundary` | `--diff` \| `--full`, `--max-issues <N>`, `--scope <FILE>`, `--lock-tests`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--strict-tools`, `--git <auto\|on\|off>` | Checks crate/component DAGs, `tarjan_scc` cycles, `DDD-001`, Ironclad AST rules, fake tests, and config/test locks (`OK\n` on pass) |
| `fast` | `--workspace`, `--max-issues <N>`, `--strict-tools`, `--git <auto\|on\|off>` | Runs `boundary`, then `cargo fmt --check`, `cargo clippy --message-format=json -D warnings`, and `ast-grep` if `sgconfig.yml` exists (`OK\n` on pass) |
| `verify` | `--workspace`, `--max-fail-lines <N>`, `--max-assert-chars <N>`, `--max-issues <N>`, `--strict-tools`, `--git <auto\|on\|off>` | Runs `fast`, then `cargo nextest` (or `cargo test -q`), `--doc`, `cargo doc -D warnings`, and writes `.archgate/verified_receipt.json` (`OK\n` on pass) |
| `mutants` | `--mutants-jobs <N>`, `--mutants-timeout <S>`, `--max-mutants <N>`, `--strict-verify`, `--strict-tools`, `--git <auto\|on\|off>` | Runs `cargo mutants --in-diff` with `.archgate/mutant_exceptions.toml` and `MUT-001..003` checks |
| `audit` | `--touched-only` \| `--full-repo`, `--top <N>`, `--max-hygiene <N>`, `--window-days <D>`, `--scip <auto\|on\|off>`, `--write-baseline` \| `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--git <auto\|on\|off>`, `--format <agent\|human>` | Runs `COH-001..004`, `SHOTGUN-*`, `hygiene`, and unidirectional `.archgate/baseline.json` ratcheting (single-line Minified JSON by default) |
| `deny` | `--strict-tools` | Runs `cargo [--offline] deny check` and spills raw logs on failure |
| `hook` | `<pre-edit \| pre-cmd \| post-audit \| stop>`, `--block-exit-code <N>`, `--input <FILE>` | Agent hook endpoints; `pre-edit`/`pre-cmd`/`post-audit` bypass workspace loading for sub-10ms latency |

### Exit Codes

- `0`: Gate passed (or `hook stop` approved via valid 3/3 `ESCALATION.json`)
- `1`: Structural/lint/test/config violation (`boundary`, `fast`, `verify`, `audit`, `deny`, `init --check`) or rejected privileged action
- `2`: Hook block (`pre-edit`, `pre-cmd`, `stop` default `--block-exit-code 2`) or mutation failure (`MUT-001`/`MUT-002`)

---

## Security & Fail-Closed Guarantees

- **Agent Lock Mode (`ARCHGATE_AGENT=1`):** Forces `lock_tests` and `lock_config` on and rejects `--unlock-config`, `--snapshot-update`, `--write-baseline`, and `init --force` with exit code `1`.
- **Canonical Path Jail:** Resolves missing target paths against their deepest canonicalized ancestor on disk, blocking `..` escapes, symlinks, and Windows NTFS junctions targeting protected files (`clippy.toml`, `Cargo.lock`, `.agents/`, etc.).
- **Write-Once Scope Contracts:** `.agents/.state/scope_contract.json` requires the exact current `head_oid`, rejects glob wildcards (`*`), forbids overwrites within the same commit, and ignores test-unlock flags.
- **Processless Command Firewall:** Scans quoted/escaped segments, piped shells/interpreters, `eval`, command substitutions, compiler bypass env vars (`RUSTFLAGS`, `RUSTC_WRAPPER`), file-pivot redirects, and recursive `-c`/`-e` strings up to depth 4.
- **3/3 Stop Circuit Breaker:** Blocks unverified code/template edits until `.archgate/verified_receipt.json` matches `tree_sha256`; allows escalation via `.agents/.state/ESCALATION.json` only after 3 consecutive failures with a matching `failed_rule`.
- **Zero Repository Pollution:** Extracts untracked Git diffs via a temporary `GIT_INDEX_FILE` copy, keeping `.git/index` SHA-256 unchanged.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the 5-Zone architecture rules and pre-PR gates, [CHANGELOG.md](CHANGELOG.md) for release notes, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
