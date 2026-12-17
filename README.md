# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**English** | [한국어](README.ko.md)

**A zero-LLM, zero-network, fail-closed verification harness and static architecture orchestrator for Rust Edition 2024 workspaces.**

ArchGate moves structural architecture enforcement, dependency-layer checks, hook-based edit/command guards, and compiler/test diagnostics out of probabilistic LLM context windows into a single native binary (`6.65 MB` stripped release build). Its core design eliminates mechanical antipatterns and AI agent slop upfront to slash code-review cost while keeping human-written Rust clean, linear, and idiomatic.

- **Edition:** Rust 2024 (`rustc >= 1.100.1`)
- **Runtime:** Zero LLM calls, zero network access, zero `build.rs`
- **License:** `MIT OR Apache-2.0`

---

## Why ArchGate

LLM coding agents typically verify Rust repositories in one of two ways: reading full source trees under prose review skills, or ingesting verbose JSON streams from Cargo tools. Both burn tens of thousands of tokens per iteration and still miss structural drift, test tampering, or fake assertions.

ArchGate compiles those checks into deterministic AST (`syn`), graph (`petgraph`), SCIP (`rust-analyzer`), VCS, and 1-shot diagnostic compression pipelines:

1. **Pre-execution containment:** `pre-edit` and `pre-cmd` hooks validate edits in memory before files or repository state change.
2. **Causal signal compression:** Passing gates emit `OK\n` (`3 bytes`); failing runs spill full raw logs to `.archgate/last_fail.log` and print capped 1-shot diagnostics.
3. **Honest degradation:** Missing optional binaries (`ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`) are explicitly recorded in `skipped` instead of guessed with heuristics.
4. **Targeted FFI/SIMD `unsafe` isolation (`v6.2`):** Normal crates keep `unsafe_code = "deny"` (`ARCH-UNSAFE-001`), while dedicated Leaf FFI/SIMD crates can opt into `allow_unsafe = true` under mandatory safety-lint enforcement and non-blocking `SIG-UNSAFE-SURFACE-001` audit coordinates.
5. **Standalone zero-footprint mode (`archgate scan`):** Run `archgate scan [PATH]` like Clippy on any Rust workspace without writing `.archgate/`, `boundaries.toml`, `justfile`, or hooks into the target repository. Multi-crate workspaces without `boundaries.toml` automatically synthesize sibling workspace crate dependencies.
6. **Architecture Inference, Drift Vetting & Decision Contracts (`v0.2.0`):** Infer starter `boundaries.toml` DAGs (`infer` / `init --infer`), audit spec-to-code drift (`vet`), inject `map` / `contract <FILE>` context at `SessionStart`, bind `[[decisions]]` / `rationale` / `frozen = true` / time-bounded `[[waivers]]` directly into `[why: ...]` errors and `pre-edit` in-memory checks (`ARCH-FROZEN-001`).

---

## Token & Context Benchmark

Measured directly on the ArchGate codebase itself (`53` source files / `15,210` LOC / `473,758 B` in `src/`; `67` files / `18,689` LOC / `593,484 B` across `src/` + `tests/`) with all external tools active (`rustc 1.100.1`, `clippy`, `rust-analyzer 1.100.1`, `cargo-nextest 0.9.152`, `ast-grep 0.51.4`, `cargo-deny 0.22.3`).

> **Token Estimation:** Using standard code tokenizer heuristics (~4 UTF-8 bytes/token), `Est. Tokens = ceil(Bytes / 4)`. All byte counts measure combined UTF-8 `stdout + stderr`.

### Clean-Run Verification

| Workflow | Baseline (`Bytes / Est. Tok`) | ArchGate (`Bytes / Est. Tok`) | Reduction |
| :--- | ---: | ---: | ---: |
| **Src Architecture & Cohesion** (`53` files) | `473,758 B` (`~118,440`) | `130 B` (`~33`) | **99.97%** |
| **Full Src + Tests Audit** (`67` files) | `593,484 B` (`~148,371`) | `130 B` (`~33`) | **99.98%** |
| **Fast Feedback Gate** (`clippy` JSON) | `89,384 B` (`~22,346`) | `3 B` (`~1`) | **>99.99%** |
| **Full Test & Doc Gate** (`clippy`+`nextest`+`doc`) | `186,078 B` (`~46,520`) | `3 B` (`~1`) | **>99.99%** |
| **Full Review + Verify Cycle** | `659,836 B` (`~164,959`) | `133 B` (`~34`) | **99.98%** |

### Failure-Path Compression (Pre-Remediation Dogfooding)

When issues exist, ArchGate caps terminal output and writes full raw diagnostics to `.archgate/last_fail.log`:

| Observed Scenario | Raw Output | ArchGate Output | Reduction |
| :--- | ---: | ---: | ---: |
| **Supply-Chain License Failure** (`cargo deny`) | `79,926 B` (`~19,982 tok`) | `55 B` (`~14 tok`) | **99.93%** |
| **27 SCIP Audit Findings** (`17` cohesion, `10` hygiene) | `473,758 B` (`~118,440 tok`) | `5,727 B` (`~1,432 tok`) | **98.79%** |

<details>
<summary>Reproducible Benchmark Commands (PowerShell)</summary>

```powershell
# Baseline raw Cargo outputs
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

ArchGate enforces its own **5-Zone unidirectional DAG** declared in [boundaries.toml](boundaries.toml), with Edition 2024 parent-child submodules (every `.rs` file `<= 450` LOC, zero `mod.rs`, zero horizontal utility dumps).

| Zone | Modules | Dependencies | Intra-Zone |
| :--- | :--- | :--- | :---: |
| **L0_core** | `policy`, `workspace` | None | Allowed |
| **L1_syntax_vcs** | `vcs`, `graph` | `L0_core` | Forbidden |
| **L2_engines** | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | Forbidden |
| **L3a_analysis** | `cohesion`, `audit` | `L0_core` .. `L2_engines` | `audit -> cohesion` |
| **L3b_shell** | `cli`, `main` | `L0_core` .. `L3a_analysis` | Allowed |

- **L0_core:** Policy parsing, zero-config synthesis, pre-edit reconstruction, canonical path jail, processless Git OID and `tree_sha256`.
- **L1_syntax_vcs:** Isolated temp-index Git/No-Git diffs, dynamic `FileRole` graph, AST test-lock, Ironclad, and shattering rules.
- **L2_engines:** Hook gates, architecture/cycle/DDD checks, 1-shot diagnostic compressor, pure-Rust SCIP decoder, Git history, template bundler.
- **L3a_analysis:** `COH-001..004` cohesion engines, shotgun-surgery churn/hot-function correlation, hygiene, and unidirectional baseline ratcheting.
- **L3b_shell:** CLI parsing (`clap`), `BufWriter` I/O, fast-path hook routing, and composite command pipelines.

### Architectural Governance (`boundaries.toml`, `v0.2.0`)

`boundaries.toml` supports backward-compatible architectural rationale and lock governance:
- **`frozen = true`:** Freezes stable zones (`ARCH-FROZEN-001` blocks edits in `pre-edit` and `boundary`).
- **`rationale`, `forbid_reasons`, `[[decisions]]`:** Explains *why* a boundary exists, appended as `[why: ...]` on `ARCH-001`, `ARCH-UNSAFE-001`, and `ARCH-FROZEN-001` diagnostics and surfaced by `contract`/`map`.
- **`[[waivers]]`:** Scoped temporary exceptions (`rule`, `scope` glob, `reason`, optional `expires = "YYYY-MM-DD"` UTC enforced via `WAIVER-EXPIRED` and tracked by `vet`).

---

## Quick Start

### Installation

#### Prebuilt Release Binary (Recommended)

Prebuilt stripped binaries (`x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/codenameis/ArchGate/releases).

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex
```

With companion tools (`just`, `ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`):

```powershell
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh
```

With companion tools:

```bash
sh scripts/install.sh --with-tools
```

#### Build from Source (Rust `>= 1.100.1`, Edition 2024)

```bash
# Directly from GitHub
cargo install --locked --git https://github.com/codenameis/ArchGate

# Or from a local checkout
cargo install --locked --path .
```

### Global Always-Full-Scan Mode (`ARCHGATE_FULL_SCAN=1`)

To use ArchGate across any Rust repository on your machine with full-repository scans enabled by default:

**Windows (PowerShell):**

```powershell
# Install globally + configure User PATH & ARCHGATE_FULL_SCAN=1
.\scripts\install.ps1 -FromSource -FullScan
```

Or configure the environment variable manually:

```powershell
[Environment]::SetEnvironmentVariable("ARCHGATE_FULL_SCAN", "1", "User")
```

**Linux / macOS:**

```bash
export ARCHGATE_FULL_SCAN=1
```

When `ARCHGATE_FULL_SCAN` is truthy (`1`, `true`, `yes`, `on`, `full`), bare commands automatically escalate:

| Command | Default (`ARCHGATE_FULL_SCAN` unset) | With `ARCHGATE_FULL_SCAN=1` | Explicit Override |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` (dirty scope) | `--full` (entire repo) | `--diff` |
| `archgate fast` | dirty packages | `--workspace` | `-` |
| `archgate verify` | dirty + rdeps | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff boundary | full boundary | `-` |

### Standalone Zero-Footprint Mode (`archgate scan`)

Run ArchGate like Clippy against any target repository without writing configuration or state files inside it:

```bash
# Full-repo standalone scan (default scope: full; zero repo writes)
archgate scan path/to/repo

# Diff-only scan for dirty files, JSON output, and an external baseline
archgate scan . --diff --format json --baseline ~/archgate-baseline.json
```

- **Zero repository footprint:** Writes no `.archgate/` directory or repository config; AST caches go to the user cache directory (`%LOCALAPPDATA%\archgate\cache\<hash>\ast_cache.json` on Windows, `$XDG_CACHE_HOME/archgate/cache/<hash>/ast_cache.json` on Linux/macOS) unless `--no-cache` or `--stateless` is passed.
- **Default full scope:** Scans the entire workspace by default; pass `--diff` for changed files only. Hard boundary violations exit `1`, while advisory `audit` findings alone exit `0`.
- **Zero-config multi-crate synthesis:** Workspaces without `boundaries.toml` automatically resolve sibling workspace crate dependencies without false cross-crate errors.

### Typical Workflow

```bash
# 0. Infer a starter boundaries.toml DAG (or scaffold with `archgate init --infer`)
archgate infer

# 1. Inspect workspace zone map or per-file architectural contract
archgate map --format text
archgate contract src/lib.rs

# 2. Scaffold 17 token-slim harness configs (preserves existing files)
archgate init

# 3. Enforce architecture, cycle, DDD, Ironclad AST, diff locks, and frozen zones
archgate boundary --full

# 4. Run boundary + fmt + clippy JSON + ast-grep (3-byte OK\n on pass)
archgate fast --workspace

# 5. Run fast + nextest/test + doctests + cargo doc + write verified receipt
archgate verify --workspace

# 6. Audit spec drift (`vet`) and cohesion, shotgun-surgery, and visibility/hygiene
archgate vet --format text
archgate audit --full-repo --scip auto --format agent
```

Zero-config fallback works automatically on Rust crates without `boundaries.toml` or `.git`. Explicit `--config <FILE>` fails closed immediately if missing.

---

## Command Reference

### Global Flags

- `--root <DIR>`: Target workspace root (default: `.`)
- `--config <FILE>`: Explicit `boundaries.toml` path (exits `1` if absent)
- `--baseline <FILE>`: External `baseline.json` path (keeps target repository untouched in standalone scans)
- `--offline`: Injects `--offline --locked` into Cargo tools and `CARGO_NET_OFFLINE=true` into `rust-analyzer`
- `--stateless`: Disables on-disk AST caches and `.archgate/` log or receipt writes

### Subcommands

| Command | Primary Role | Pass Output |
| :--- | :--- | :--- |
| `scan` | Run standalone zero-footprint `boundary` + `audit` scan on `[PATH]` (`full` by default, `--diff` optional) | Summary + coordinates / JSON |
| `infer` | Infer layered zone DAG (`L0_core`..`L{k}`, `unsafe` crate isolation) from Cargo/`use` graph | `boundaries.toml` (or write summary) |
| `vet` | Audit `boundaries.toml` vs code/history drift (`VET-UNOWNED`, `VET-STALE-*`, `VET-ONE-WAY`, co-change, waivers) | Drift summary / JSON |
| `contract` | Show per-file zone rules, decisions, Dual-LOC caps, `pub` symbols, downstream zones, and co-change partners | Compact contract / JSON |
| `map` | Render workspace zone topology, lock/unsafe flags, rationale, and unowned units | Text / Mermaid / JSON |
| `init` | Deploy or drift-check 17 embedded harness templates (`--infer` auto-generates `boundaries.toml`) | JSON summary |
| `boundary` | Enforce crate/zone DAGs, `tarjan_scc` cycles, `DDD-001`, `ARCH-UNSAFE-001`, `ARCH-FROZEN-001`, Ironclad AST, diff locks | `OK\n` (3 B) |
| `fast` | Run `boundary`, `cargo fmt --check`, `clippy` JSON, and `ast-grep` | `OK\n` (3 B) |
| `verify` | Run `fast`, `nextest`/`test`, `--doc`, `cargo doc`, and issue receipt | `OK\n` (3 B) |
| `mutants` | Run `cargo mutants --in-diff` with `MUT-001..003` checks | `OK\n` (3 B) |
| `audit` | Run `COH-001..004`, `SHOTGUN-*`, hygiene, `SIG-*` (`SIG-UNSAFE-SURFACE-001`), and baseline ratcheting | 1-line JSON |
| `deny` | Run `cargo deny check` and spill raw logs on failure | `OK\n` (3 B) |
| `hook` | Fast-path `session-start`, in-memory arch `pre-edit`, `pre-cmd`, `post-audit`, and `stop` gates | `injectSteps` or 0 B |

<details>
<summary>Detailed Subcommand Flags</summary>

- `scan`: `[PATH]`, `--diff`, `--no-cache`, `--format <text|json>`, `--checks <all|boundary|audit>`, `--scip <auto|on|off>`, `--git <auto|on|off>`
- `infer`: `--write`, `--force`, `--by <auto|crate|module>`, `--git <auto|on|off>`
- `vet`: `--format <text|json>`, `--window-days <DAYS>`, `--git <auto|on|off>`
- `contract`: `<FILE>`, `--format <text|json>`, `--window-days <DAYS>`, `--git <auto|on|off>`
- `map`: `--format <text|mermaid|json>`, `--git <auto|on|off>`
- `init`: `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain <VER>`
- `boundary`: `--diff` | `--full`, `--max-issues <N>`, `--scope <FILE>`, `--lock-tests`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--strict-tools`, `--git <auto|on|off>`
- `fast`: `--workspace`, `--max-issues <N>`, `--strict-tools`, `--git <auto|on|off>`
- `verify`: `--workspace`, `--max-fail-lines <N>`, `--max-assert-chars <N>`, `--max-issues <N>`, `--strict-tools`, `--git <auto|on|off>`
- `mutants`: `--mutants-jobs <N>`, `--mutants-timeout <S>`, `--max-mutants <N>`, `--strict-verify`, `--strict-tools`, `--git <auto|on|off>`
- `audit`: `--touched-only` | `--full-repo`, `--top <N>`, `--max-hygiene <N>`, `--window-days <D>`, `--scip <auto|on|off>`, `--write-baseline` | `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--git <auto|on|off>`, `--format <agent|human>`
- `deny`: `--strict-tools`
- `hook`: `<pre-edit|pre-cmd|post-audit|session-start|stop>`, `--block-exit-code <N>`, `--input <FILE>`

</details>

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Gate passed, or `hook stop` approved via valid 3/3 `ESCALATION.json` |
| `1` | Architecture, lint, test, config, or drift violation; rejected privileged action |
| `2` | Hook block (`pre-edit`, `pre-cmd`, `stop`) or mutation failure (`MUT-001`/`MUT-002`) |

---

## Security & Fail-Closed Guarantees

- **Agent Lock Mode (`ARCHGATE_AGENT=1`):** Forces `lock_tests` and `lock_config` on and rejects `--unlock-config`, `--snapshot-update`, `--write-baseline`, and `init --force` with exit code `1`.
- **Canonical Path Jail:** Resolves missing target paths against their deepest canonicalized ancestor on disk, blocking `..` escapes, symlinks, and Windows NTFS junctions targeting protected files.
- **Write-Once Scope Contracts:** `.agents/.state/scope_contract.json` requires the exact current `head_oid`, rejects glob wildcards (`*`), forbids overwrites within the same commit, and ignores test-unlock flags.
- **Processless Command Firewall:** Scans quoted/escaped segments, piped shells, `eval`, command substitutions, compiler bypass env vars (`RUSTFLAGS`, `RUSTC_WRAPPER`), file-pivot redirects, and recursive `-c`/`-e` strings up to depth 4.
- **3/3 Stop Circuit Breaker:** Blocks unverified edits until `.archgate/verified_receipt.json` matches `tree_sha256`; allows escalation via `.agents/.state/ESCALATION.json` only after 3 consecutive failures with a matching `failed_rule`.
- **Zero Repository Pollution:** Extracts untracked Git diffs via a temporary `GIT_INDEX_FILE` copy, keeping `.git/index` SHA-256 unchanged.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the 5-Zone architecture rules and pre-PR gates, [CHANGELOG.md](CHANGELOG.md) for release notes, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
