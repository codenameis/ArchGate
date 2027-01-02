# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#architecture-security-threat-model-and-license)

**English** | [한국어](README.ko.md)

**A deterministic Rust Edition 2024 architecture harness, trust-boundary gate, standalone review reporter, and context slicer — with an optional loopback LLM triage sidecar.**

ArchGate enforces repository integrity, compiler lints, unidirectional layer DAGs, public API / error type-leakage rules, anti-evasion AST checks, and optional Mermaid design alignment inside a single native Rust binary. Every deterministic gate executes with zero network access and zero language model. Optional semantic triage (`--with-local-slm` / `--require-slm`) runs only when explicitly requested against a loopback OpenAI-compatible `llama-server` endpoint, and never decides layer or Mermaid boundaries.

- **Edition:** Rust 2024 (`rustc >= 1.100.1`)
- **Version:** `0.2.0`
- **Runtime:** Deterministic static core; optional loopback `llama.cpp` sidecar; no `build.rs`
- **License:** `MIT OR Apache-2.0`

---

## Core Design Principle

Static checks, local triage, and frontier/human review each own strictly separated jobs:

- **Hard Blocks (`Error`, deterministic):** Layer DAG & intra-zone rules (`ARCH-001`), module/crate cycles (`ARCH-002`, `RG-DAG-002`), public API and `*Error` type leakage (`ARCH-LEAK-001` / `RG-LEAK-001`), `unsafe`/TCB isolation, trust-lock hashes (`boundaries.toml` and `rattle-gate.toml` protected against agent self-waivers), expired waivers (`WAIVER-EXPIRED`), and forced Clippy/anti-hack rules.
- **Actionable Static Warnings (`Warning`, deterministic):** High-signal structural findings surfaced in `FrontierReviewPacket` (and blocking with exit `12` under opt-in `--fail-on-arch-warn`): direct pass-through wrappers (`ARCH-WARN-PASSTHROUGH`), public boundary `Arc<Mutex<T>>` / `Arc<RwLock<T>>` (`ARCH-WARN-BOUNDARY-SYNC`), public boundary `Box<dyn Trait>` (`ARCH-WARN-BOUNDARY-DYN`), and `boundaries.toml` vs. `deny.toml` `[bans].deny` drift (`ARCH-DENY-SYNC`).
- **Decision Lock (`approved_governance`):** Human-approved `[[decisions]]` and active `[[waivers]]` from `boundaries.toml` are embedded into `FrontierReviewPacket` so repeated adversarial reviews do not re-flag settled boundary trade-offs.
- **Optional Local LLM Triage (Tier 3, opt-in):** Restricted strictly to bounded 40-to-80-line single-function slices with compiler-extracted `[STATIC_FACTS]` (error swallowing, borrow-evasion `.clone()`, hollow stubs, `// SAFETY:` alignment). It never enforces layer or architecture boundaries.

---

## Pipeline Architecture

```mermaid
flowchart LR
    Diff["Workspace Diff / Full Repo"] --> T0["Tier 0: Trust Lock<br/>RG-TRUST-001..004<br/>(exit 10)"]
    T0 --> T1["Tier 1: Forced Clippy<br/>RG-CLIPPY-001..008<br/>(exit 11)"]
    T1 --> T2["Tier 2-A/B/C/D: Static Graph<br/>DAG, LEAK, TCB, COH, RUST, HACK, TEST, MMD<br/>(exit 12 / 13 / 15)"]
    T2 -->|violation| Reject["Inline Rejection<br/>1-3 lines, cap 10 + last_fail.log"]
    T2 -->|pass| Gov["Governance & Warning Gate<br/>WAIVER-EXPIRED (exit 12)<br/>ARCH-WARN-* / ARCH-DENY-SYNC"]
    Gov -->|"--fail-on-arch-warn & warnings > 0"| WarnFail["Fail-Fast Packet / Exit 12<br/>(skips SLM & mutants)"]
    Gov -->|pass, deterministic| Pass["OK / Optional Mutants (exit 14)"]
    Gov -->|pass, --with-local-slm| T3["Tier 3: Optional Local LLM<br/>RG-SLM-001..004, 40-80 line slices<br/>loopback 127.0.0.1:8091"]
    T3 -->|escalated or TCB fail-closed| Packet["Tier 4: FrontierReviewPacket<br/>Warnings + Approved Governance + Slices<br/>(JSON + MD, <= 12,000 tok)"]
    T3 -->|all benign| Pass
```

- **Fail-fast ordering:** Tier 0 failures stop before Clippy or AST analysis; expired waivers and `--fail-on-arch-warn` stop before slow SLM triage or `cargo-mutants` runs.
- **No silent downgrade:** `WAIVER-EXPIRED` is always treated as `Severity::Error` (`exit 12` in `review`), regardless of `--fail-on-arch-warn`.
- **Anti-self-waiver protection:** `boundaries.toml` is included in `default_protected_globs()` alongside `rattle-gate.toml`, `clippy.toml`, `deny.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `.cargo/config.toml`, and `specs/**/*.mmd`.

---

## What ArchGate Checks Better (Tool Comparison)

| Audit Criterion | `rustc + clippy` | `cargo-deny` | Pure Adversarial LLM Full-Review | ArchGate (Static + `FrontierReviewPacket`) |
| :--- | :---: | :---: | :---: | :---: |
| **Single-crate module DAG (incl. `PatStruct` / `PatTupleStruct` FQN paths)** | No | No (crate-level only) | Probabilistic | **Deterministic (`ARCH-001` / `RG-DAG-001`)** |
| **Transitive crate bans + config drift sync** | No | Yes (bans only) | Probabilistic | **Deterministic (`cargo-deny` + `ARCH-DENY-SYNC`, rejects version-pinned drift)** |
| **Public API & `*Error` type leakage (module-scoped `use` alias resolution)** | No | No | High recall, high token cost | **Deterministic (`ARCH-LEAK-001` / `RG-LEAK-001`, zero child shadowing FP)** |
| **Module / crate SCC dependency cycles** | Partial (crate-level only) | No | Probabilistic | **Deterministic (`ARCH-002` / `RG-DAG-002`, `tarjan_scc`)** |
| **Structural smells (banned names, pass-through, `Arc<Mutex>` / `Box<dyn>` at `pub`)** | Partial (`too_many_arguments`, etc.) | No | Good, noisy across reruns | **Deterministic (`RG-COH-001..005`, `ARCH-WARN-*`, opt-in `--fail-on-arch-warn`)** |
| **Anti-reward-hacking & trust lock (`#[allow]`, test deletion, stubs, weak `.is_ok()` tests)** | Partial (`allow` only if forbidden) | No | Catchable, expensive to re-audit | **Deterministic (Tier 0 `RG-TRUST-001..004` + Tier 2-C `RG-HACK`/`RG-TEST` + `trust-lock`)** |
| **Ping-pong suppression of approved trade-offs** | No | No | Weak (re-flags settled decisions) | **Deterministic (`approved_governance` embeds `[[decisions]]` & active `[[waivers]]`)** |
| **Full-repo token cost per audit pass** | Low (raw JSON noisy) | Low | Very high (`~555,614` est. tok on this repo) | **Near-zero on static pass (`1–42` est. tok); packet capped `<= 12,000` tok** |
| **Semantic residual (temporal decomposition, wrong business formula + matching wrong test)** | No | No | **Strong** | **Explicit hand-off via `FrontierReviewPacket` (`0/2` static; hybrid review required)** |

---

## Measured Token Savings vs. Pure Adversarial Full-Review

Measured live on this repository at commit `34858d8` with `--stateless` (`src/`: **`168` `.rs` files / `55,768` LOC / `1,830,509` B**; `tests/`: **`18` `.rs` files / `10,816` LOC**; combined `src/` + `tests/`: **`186` `.rs` files / `66,584` LOC / `2,222,454` B**). Token estimates use `ceil(bytes / 4)` over UTF-8 output bytes.

| Command / Baseline | Exit | Raw Output Bytes | Est. Tokens | Wall Time | Reduction vs. Full-Repo Raw (`2,222,454 B` / `~555,614` tok) |
| :--- | :---: | ---: | ---: | ---: | ---: |
| **Baseline: Full `src/` + `tests/` raw context** | — | `2,222,454 B` | `~555,614` | — | — |
| **Baseline: `src/` raw context only** | — | `1,830,509 B` | `~457,628` | — | — |
| **Baseline: Raw `cargo clippy --workspace --all-targets --message-format=json`** | `0` | `91,763 B` | `~22,941` | — | — |
| `archgate boundary --full --stateless` | `0` | `4 B` (`OK\r\n`; `3 B` LF) | `~1` | — | **>99.99%** |
| `archgate scan . --clippy off --format agent --no-cache` | `2` | `126 B` | `~32` | — | **99.99%** |
| `archgate audit --full-repo --scip off --format agent --stateless` | `0` | `167 B` | `~42` | `8.2s` | **99.99%** |
| `archgate fast --workspace --stateless` | `0` | `4 B` (`OK\r\n`; `3 B` LF) | `~1` | `16.4s` | **>99.99%** vs. clippy JSON (`91,763 B`) |
| `archgate verify --workspace --stateless` | `0` | `4 B` (`OK\r\n`; `3 B` LF) | `~1` | `70.8s` | **>99.99%** |
| `archgate check --full --fast-ast-only --stateless`\* | `12` | `1,646 B` | `~412` | — | **99.93%** (cap 10 inline + `1425` logged) |
| `archgate review --skip-mutants --format markdown --stateless`\*\* | `11` | `2,132 B` | `~533` | — | **99.90%** |
| `FrontierReviewPacket` hard cap (`max_packet_tokens`) | — | — | `<= 12,000` | — | **>=97.84%** |
| `archgate report . --no-cache --format markdown`† | `0` | `437,863 B` | `~109,466` | `20.4s` | **80.30%** (human dump, not compact gate) |

- \* Self-run `check --full --fast-ast-only` reports `1,435` items (primarily `RG-COH-003` on public config structs such as `AuditOptions`), capped at `10` inline with the remaining `1,425` written to `.rattle-gate/last_fail.log`.
- \*\* Self-run `review --skip-mutants` hits `RG-CLIPPY-007` (`too_many_arguments` `6/5`) because `rattle-gate.toml` enforces stricter `fn_args_max = 5` than `clippy.toml`'s `6`.
- † `report --format markdown` emits a full verbose human-readable audit report; use `audit --format agent`, `boundary`, `fast`, `verify`, `check`, or `FrontierReviewPacket` for agent loops.
- **Overhead note on tiny fixtures:** On the 3-file `parity_demo` fixture (`2,504 B` / `~626` est. tok), the emitted `FrontierReviewPacket` JSON is `4,935 B` (`978` est. tok reported in `workspace_meta.estimated_tokens`). Packet slicing saves tokens only once the target codebase exceeds the fixed packet framing overhead.

---

## Empirical Detection Parity (Pure Adversarial LLM vs. ArchGate System)

A controlled synthetic Rust fixture (`parity_demo`, `2,504 B` / `~626` est. tok) containing 10 defect groups (`D01..D10`), 2 intentional semantic/design residuals (`R01`, `R02`), and 3 benign controls (`C01..C03`) was audited independently by:
1. A cold read-only `rust-ste-reviewer` subagent (zero prior ArchGate output), which returned `VERDICT: REJECTED` with **14 numbered findings** (`10 [BLOCKER]`, `4 [HIGH]`) and `0 / 3` false positives.
2. ArchGate with **zero LLM** in two stages reflecting fail-fast execution: Stage 1 with hard blocks enabled (`boundary`, `check`, `report`), and Stage 2 with hard blocks removed (`review --skip-mutants --fail-on-arch-warn`, `4.4s`, `slm_status = "SKIPPED_ARCH_WARN"`).

| Group | Defect / Control | Cold Reviewer (#) | ArchGate Static (0 LLM) | Result |
| :--- | :--- | :---: | :--- | :---: |
| `D01` | `domain -> infra` `DbConn` leak + `fetch_order` | #1 | `ARCH-001` (`domain.rs:3`) + `ARCH-LEAK-001` (`:11`) | Match |
| `D02` | `crate::infra::Payload { .. }` `PatStruct` FQN edge | #2 | `ARCH-001` (`domain.rs:17`) | Match |
| `D03` | `use sqlx as db;` `OrderError::Db` leak | #3 | `ARCH-001` (`:4`) + `ARCH-LEAK-001` (`:7`) | Match |
| `D04` | `pub mod sub` `sqlx::Error` leak | #4 | `ARCH-001` (`:24`) + `ARCH-LEAK-001` (`:25`) | Match |
| `D05` | `svc_a <-> svc_b` dependency cycle | #6 | `ARCH-002` (`svc_b.rs:1`) | Match |
| `D06` | `src/utils.rs` horizontal utility dump | #12 | `ARCH-001` (`utils.rs:1`) | Match |
| `D07` | `deny.toml` version-pinned `sqlx@0.7` drift | #5 | `ARCH-DENY-SYNC` (`deny.toml:1`, Stage 2) | Match |
| `D08` | `forward_id -> internal_id` pass-through wrapper | #13 | `ARCH-WARN-PASSTHROUGH` (`:15`, Stage 2) | Match |
| `D09` | `SharedState` (`Arc<Mutex<i32>>`) + `make_sink` (`Box<dyn Send>`) | #10 (grouped) | `ARCH-WARN-BOUNDARY-SYNC` (`:19`) + `ARCH-WARN-BOUNDARY-DYN` (`:21`, Stage 2) | Match |
| `D10` | `parse_cents` silent `unwrap_or_default`, `compute_tax` hollow stub, `weak_oracle_test` `.is_ok()`-only | #8, #9, #14 | `RG-HACK-005` (`:53`), `RG-HACK-004` (`:56`), `RG-TEST-003` (`:90`) via `report` | Match |
| `R01` | `init_tx` / `validate_tx` / `commit_tx` temporal decomposition | #11 | Static miss (`0/1`); queued in `business_logic_review_units` | Hybrid |
| `R02` | `discounted_price` `saturating_add` sign bug + matching wrong-oracle test | #7 | Static miss (`0/1`); queued in `business_logic_review_units` + `paired_test_assertions` | Hybrid |
| `C01..C03` | `load_path(impl AsRef<Path>)`, `parse_port(&str)` (`raw.parse()`), `pub mod shadowed` local `Error` | `0 / 3` FP | `0 / 3` FP | Clean |

- **Mechanical defects (`D01..D10`, reviewer findings `#1..#6, #8..#10, #12..#14`):** **`12 / 12` (`100%` parity)** at `0` LLM tokens (`86–126 ms` Stage 1; `4.4s` Stage 2). Stage 1 `check` also flagged `RG-COH-003` on `src/infra.rs:3` (pub field `id`).
- **Benign controls (`C01..C03`):** **`0 / 3` false positives** for both systems.
- **Semantic/design residuals (`R01`, `R02`):** ArchGate static detection is **`0 / 2` by design** — both items plus `explicit_review_questions` were surfaced in `FrontierReviewPacket` (`978` est. tok).
- **Hybrid (`ArchGate Static + Single-Shot FrontierReviewPacket`):** **`14 / 14` (`100%` parity)** when the packet is handed off to a frontier reviewer.

### Prior Local 3B SLM Triage Benchmark (`Nanbeige4.3-3B-Q4_K_M`, Commit `7d2c1d2`)

Historical 30-case balanced dataset (`15 VIOLATION / 15 BENIGN`) measured at commit `7d2c1d2` on **`NVIDIA GeForce RTX 3060 Laptop GPU`** (`6,144 MiB` VRAM, `1,954 -> 5,181 MiB`, boot `2.09s`, `ORPHAN_LLAMA=0`, `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384`). **These figures apply to `Nanbeige4.3-3B-Q4_K_M` only and were not re-measured on `Qwen4-35B-A3B`.**

| Mode | Acc | EscAcc | FPR | FNR / EscFNR | Cited | FB | `T4_TCB` | `T4_zero_conf` | p50 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `A` (Before, no budget / old T4 rubric) | `73.3%` | `73.3%` | `53.3%` | `0.0% / 0.0%` | `100.0%` | `6` | `50.0%` (`FP 3`) | `0` | `2,958 ms` |
| `A_fixed` (Default Hybrid) | `83.3%` | `83.3%` | `33.3%` | `0.0% / 0.0%` | `100.0%` | `0` | `100.0%` (`6/6`) | `0` | `3,058 ms` |
| `B` (Before, budget `384` / old T4 rubric) | `80.0%` | `80.0%` | `40.0%` | `0.0% / 0.0%` | `100.0%` | `0` | `50.0%` (`FP 3`) | `1` | `10,867 ms` |
| `B_fixed` (Full Thinking Opt-in) | `93.3%` | `96.7%` | `6.7%` | `6.7% / 0.0%` | `93.3%` | `0` | `83.3%` (`FP 0, U 1`) | `0` | `10,607 ms` |

---

## Rule Specification (Tier 0 to Tier 4)

The hard file-length circuit breaker is **`<= 800` production LOC** and **`<= 1,100` total LOC** (with inline `#[cfg(test)]`) across `RG-COH-002`, `pre-edit`, and `audit` `file_bloat`. Cohesive `< 500` prod LOC modules should stay unified instead of being mechanically sliced.

| Tier | Exit | Rule IDs | Scope |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | Trust-substrate SHA-256 hashes (including `boundaries.toml`), `Cargo.toml` lint locks, baseline `#[test]` append-only lock, assertion monotonicity, forbidden `#[allow]` / `#[expect]` outside `[tcb]` |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | Forced `-D` flags injected via `CARGO_ENCODED_RUSTFLAGS`: `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, excessive bools, complexity/lines/args, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-LEAK-001` (`ARCH-LEAK-001`), `RG-TCB-001`, `RG-COH-001..005` | Layer DAG & intra-zone rules, `tarjan_scc` cycles (with Cohesive Merge Rule guidance for sibling cycles), `pub` API / `*Error` type leakage, `unsafe`/FFI/`asm!`/`static mut` TCB isolation, banned filenames (`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, `aux`, `ext`, `ops`, `mod`, `*_part*`, `*_wave*`), `800 prod / 1,100 total LOC` / nesting `<= 4` / fan-out `<= 12`, private fields, enum delegation, tramp data and data clumps |
| **Tier 2-A Warnings** | `0` / `12`\* | `ARCH-WARN-PASSTHROUGH`, `ARCH-WARN-ACCESSOR-FACADE`, `ARCH-WARN-CQS-MUT-QUERY`, `ARCH-WARN-BOUNDARY-SYNC`, `ARCH-WARN-BOUNDARY-DYN`, `ARCH-DENY-SYNC`, `WAIVER-EXPIRED` | Direct pass-through `pub fn` (excludes generic/`impl Trait` thin delegates and non-`self` transforms like `parse`/`trim`/`clone`), bloated trivial 1-line field accessor facades (`>= 12` accessors & `>= 50%` of inherent methods), read-only `is_*`/`has_*` queries taking `&mut self`, `Arc<Mutex>`/`Arc<RwLock>` and `Box<dyn Trait>` at `pub` boundaries (fn, method, trait, struct field, enum variant, type alias), `boundaries.toml` `forbid_crates` vs. `deny.toml` `[bans].deny` sync (ignoring version-pinned bans). \*Exits `12` on `WAIVER-EXPIRED` or with `--fail-on-arch-warn`. |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | Undeclared magic literals and hardcoded paths/URLs, noise constants (`ONE = 1`), multi-field `Deref`/`DerefMut`, stringly-typed state branches, `Box::leak`/`mem::forget`, `RefCell` misuse, wide `Arc<Mutex<T>>`, generic monomorphization bloat |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | `#[cfg(test)]` in prod bodies, `process::exit(0)` in test paths, test-fixture literal overfitting, hollow stubs, silent `Result::Err` swallowing, vacuous assertions, orphan tests, weak `.is_ok()`/`.is_some()` oracles, optional `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | Optional Mermaid (`specs/*.mmd`) validation (skipped automatically when no `.mmd` files exist): pre-lock syntax/mapping/reachability/dead-end/edge-budget checks, bidirectional `Spec \ Code` and `Code \ Spec` diff |
| **Tier 3** | `16` | `RG-SLM-001..006` | Optional loopback LLM triage (`Opus-Distill Qwen3.6-35B-A3B Q4_K_M` default with Gated DeltaNet MoE, `--load-mode none --fit on --reasoning-format deepseek --reasoning-budget 1536`, live `/v1/models` auto-detection; `gpt-oss-20b` / `Nanbeige4.3-3B` optional fallbacks): `001..004` on 40-to-80-line slices, `005` adversarial side-effect diff scout (unified `-`/`+` lines, 1-hop `[LINKED_CONTEXT]`, disambiguated signatures, `[PAIRED_TESTS]`, Edition 2024 syntax guard), and `006` diff-touched test-oracle quality scout with `prod_api` listings |
| **Tier 4** | `0` / `12` / `16` | Output layer | Inline 1-to-3-line rejections (cap `10`, full log in `.rattle-gate/last_fail.log`) and self-contained `FrontierReviewPacket` (`.json` + `.md`, budget `<= 12,000` tokens) with `architecture_warnings` and `approved_governance` |

---

## Installation and Quick Start

### Prebuilt Binary

Release archives and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/codenameis/ArchGate/releases) for `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, and `x86_64-apple-darwin`.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex

# Include companion tools (just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer)
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh

# Include companion tools
sh scripts/install.sh --with-tools
```

### Build from Source (`rustc >= 1.100.1`, Edition 2024)

```bash
cargo install --locked --git https://github.com/codenameis/ArchGate
# or from a local checkout
cargo install --locked --path .
```

### Common Workflows

```bash
# 1. Infer a starter boundaries.toml DAG and deploy 17 harness templates
archgate infer --write
archgate init

# 2. Zero-footprint standalone scan or full Markdown/JSON review report
archgate scan path/to/repo --clippy on
archgate report path/to/repo --with-clippy --format markdown --out review.md

# 3. Fast and full verify gates (3-byte OK\n on pass)
archgate boundary --full
archgate fast --workspace
archgate verify --workspace

# 4. Rattle-Gate deterministic check + review packet (no LLM required)
archgate trust-lock
archgate check --full
archgate review --skip-mutants --emit-packet .rattle-gate

# 5. Fail-fast when unwaived architecture warnings remain (skips SLM and mutants)
archgate review --skip-mutants --fail-on-arch-warn --format json

# 6. Optional local LLM triage + escalation packet
archgate review --with-local-slm --skip-mutants --fail-on-escalation --emit-packet .rattle-gate
```

### Global Always-Full-Scan Mode (`ARCHGATE_FULL_SCAN=1`)

Setting `ARCHGATE_FULL_SCAN` to `1`, `true`, `yes`, `on`, or `full` promotes default diff commands to full-workspace scans unless overridden:

| Command | Default | With `ARCHGATE_FULL_SCAN=1` | Override |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` | `--full` | `--diff` |
| `archgate fast` | dirty packages | `--workspace` | `-` |
| `archgate verify` | dirty + rdeps | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff boundary | full boundary | `-` |

---

## Architecture Boundary & Warning Examples

### 1. Public API & Error Leakage (`ARCH-LEAK-001` / `RG-LEAK-001`, Hard Block)

Module-scoped alias resolution catches direct paths, crate renames, and inline `pub mod` imports without poisoning shadowed names in sibling or child modules:

```rust
// Inside `domain` zone (forbid_crates = ["sqlx"], allow_depends_on = [])
use sqlx as db;

pub enum OrderError {
    Db(db::Error), // ARCH-LEAK-001: exposes forbidden crate type `sqlx::Error`
}

pub fn fetch(conn: crate::infra::DbConn) -> Result<(), OrderError> { // ARCH-LEAK-001
    let _ = conn;
    Err(OrderError::Db(loop {}))
}

pub mod sub {
    use sqlx::Error;
    pub fn leak(e: Error) -> Error { e } // ARCH-LEAK-001
}

pub mod shadowed {
    pub struct Error; // Clean: child definition is NOT poisoned by parent/sibling `use`
    pub fn ok(e: Error) -> Error { e }
}
```

### 2. Actionable Architecture Warnings & Waiver Decision Lock

```toml
# boundaries.toml
[[zones]]
name = "domain"
profile = "domain_model"
modules = ["domain"]
allow_depends_on = []
forbid_crates = ["sqlx"]

[[decisions]]
id = "D-01"
statement = "Keep domain crate free of DB driver types"
rationale = "Prevents transitive coupling and simplifies unit tests"

[[waivers]]
id = "W-01"
rule = "ARCH-WARN-PASSTHROUGH"
scope = "src/domain.rs"
reason = "Stable public facade kept for external callers"
expires = "2027-06-30"
```

Active `[[decisions]]` and non-expired `[[waivers]]` appear under `# Approved Governance Decisions & Active Waivers (Do Not Re-Flag)` in `frontier_packet.md`, while unwaived warnings appear under `# Architecture & Boundary Warnings (Action Required: Fix or Human-Approved Waiver)`. Expired waivers are reported as `WAIVER-EXPIRED` errors (`exit 12`).

Pair `forbid_crates` with `deny.toml` `[bans].deny` wrappers to block transitive leaks via `cargo-deny`:

```toml
# deny.toml
[bans]
wildcards = "deny"
deny = [
    { crate = "sqlx", wrappers = ["infra-db"], reason = "DB I/O isolated to infra-db" },
]
```

Version-pinned bans (e.g., `"sqlx@0.7"` or `{ name = "sqlx", version = "=0.7.0" }`) do not satisfy `ARCH-DENY-SYNC` because newer versions remain transitively unrestricted.

---

## Optional Local LLM Sidecar (Tier 3)

The local LLM sidecar is disabled by default. Without `--with-local-slm` or `--require-slm`, ArchGate never starts `llama-server` and never issues HTTP requests.

### Supported Local Profiles

| Profile | Script | Model Asset | Runtime Notes |
| :--- | :--- | :--- | :--- |
| **Default auto-selected (when present)** | `models/start-qwen4-opencode.ps1` | `qwen4-opencode/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf` (+ shard 2 + optional F16 LoRA) | Uses `--load-mode mmap --lazy-mode on --fit on --fit-target 1024 --fit-ctx 8192`. **Memory note:** On 32 GB RAM / 6 GB VRAM laptops, CPU-offloaded MoE weights plus mmap pages can push system RAM to ~90-96%. Run standalone only or select Nanbeige explicitly. |
| **6 GB VRAM / Low-RAM fallback** | `models/start-sidecar.ps1` | `Nanbeige4.3-3B-Q4_K_M.gguf` | Loaded with `-ngl 99`; fits fully inside 6 GB VRAM with minimal system RAM overhead. |

- **Integrity check:** Verifies SHA-256 of the model, sibling shards, and optional LoRA against `expected_model_sha256` / `expected_lora_sha256` or `SHA256SUMS.txt` before autostart.
- **Loopback enforcement:** Rejects non-loopback endpoints (default `http://127.0.0.1:8091/v1/chat/completions`).
- **Model search order:** `[slm_sidecar].models_dir` -> `ARCHGATE_MODELS_DIR` -> `<root>/models` -> `~/.archgate/models` (`%USERPROFILE%\.archgate\models`) -> `<ancestor>/models` (up to 8 ancestors above the executable).
- **Mandatory reasoning contract:** `loader.rs` locks `enable_thinking = true`, `tcb_enable_thinking = true`, `reasoning_effort = "xhigh"`, `reasoning_budget` in `-1..=65536` (`!= 0`), and `reasoning_budget < completion_cap` when `reasoning_budget > 0`.

```powershell
# Keep Qwen4 warm (high RAM usage on 32 GB hosts; stop when finished)
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action background -ContextSize 16384 -ReasoningBudget 3072
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action status
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action stop

# Lightweight 3B sidecar (6 GB VRAM safe)
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action background -ContextSize 8192 -ReasoningBudget 384
```

### Bounded Triage Tasks

| Rule ID | `task_kind` | Purpose | Default Completion Cap | Escalation Rule |
| :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | Error swallowing vs. legitimate fallback | `4096` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | Borrow-evasion `.clone()` / `*_cloned()` wrapper vs. justified copy | `4096` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Semantic hollow stub bypassing Def-Use | `4096` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` precondition vs. guard logic | `4096` | Fail-closed: `verdict != BENIGN` or `confidence < 0.85` |
| `RG-SLM-005` | `DIFF_LOGIC_AND_INVARIANT_SCOUT` | Diff scout nominating TOCTOU/lock, state-transition, `*_cloned`/CQS, or wrong-oracle suspects (default `6` slices, `120` lines) | `4096` | `VIOLATION` (`>= 0.70`) or `UNCERTAIN` (`>= 0.75`) |

Default sampling and budgets (`src/policy/rattle_config/defaults.rs`): `model = "qwen4-35b-a3b-opencode"`, `context_size = 16384`, `max_input_tokens = 6144`, `reasoning_budget = 3072`, `reasoning_effort = "xhigh"`, `fit_target_mib = 1024`, `max_slices_per_audit = 8`, `max_diff_scout_slices = 6`, `diff_scout_max_lines = 120`, `diff_scout_confidence_threshold = 0.70`, `timeout_ms = 240000`, `tcb_timeout_ms = 300000`, `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`.

---

## Configuration and CLI Reference

### Configuration Files

1. **`rattle-gate.toml`** (strict `deny_unknown_fields` validation; see [SPEC.md](SPEC.md)):
   - Sections: `[workspace]`, `[trust_boundary]`, `[clippy_force]`, `[[layers]]`, `[tcb]`, `[cohesion]`, `[rust_antipatterns]`, `[reward_hacking]`, `[mutation]`, `[[mutant_exceptions]]`, `[mermaid]`, `[slm_sidecar]`, `[frontier_packet]`.
   - Key defaults: `max_prod_loc = 800`, `max_total_loc = 800`, `cognitive_complexity_max = 15`, `fn_lines_max = 80`, `fn_args_max = 5` (`clippy.toml` sets `too-many-arguments-threshold = 6`), `max_packet_tokens = 12000`, `output_formats = ["json", "markdown"]`.
   - When `rattle-gate.toml` is absent, ArchGate adapts `boundaries.toml` automatically.
2. **`boundaries.toml`** (Zone DAG and governance contracts; see [boundaries.toml](boundaries.toml)):
   - `[[zones]]` (`allow_depends_on`, `allow_intra_zone`, `forbid_crates`, `allow_unsafe`, `frozen = true`, `sans_io = true`), `[[decisions]]`, and `[[waivers]]` (`rule`, `scope`, `reason`, optional UTC `expires = "YYYY-MM-DD"`).
   - Protected by default in `trust-lock` (`default_protected_globs()`).
3. **`.agents/.state/scope_contract.json`** (write-once per commit anti-shotgun contract):
   - Requires exact current `head_oid` and concrete `allowed_files` paths (no `*` wildcards); blocks edits outside the contract above 5 files.

### Global Flags

- `--root <DIR>`: Target workspace root (default: `.`)
- `--config <FILE>`: Explicit `boundaries.toml` or `rattle-gate.toml` path (fails closed if missing)
- `--baseline <FILE>`: External baseline JSON path
- `--offline`: Passes `--offline --locked` to Cargo tools and `CARGO_NET_OFFLINE=true` to `rust-analyzer`
- `--stateless`: Disables on-disk AST caches and `.archgate/` log or receipt writes

### Subcommands (All 18)

| Subcommand | Purpose | Key Flags |
| :--- | :--- | :--- |
| `scan` | Zero-footprint standalone `boundary` + `audit` scan | `[PATH]`, `--diff`, `--no-cache`, `--format`, `--checks`, `--scip`, `--git`, `--clippy` |
| `report` | Read-only combined Markdown/JSON/Text review report (boundary + rattle + cohesion + shotgun + hygiene + signals + optional clippy/SCIP/SLM) | `[PATH]`, `--format <markdown\|json\|text>`, `--out <FILE>`, `--with-clippy`, `--scip`, `--git`, `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--max-slm-slices <N>`, `--no-cache`, `--fail-on-issues` |
| `infer` | Infer layered zone DAG from Cargo/`use` graph | `--write`, `--force`, `--by <auto\|crate\|module>`, `--git` |
| `vet` | Audit `boundaries.toml` vs. code/history drift | `--format`, `--window-days`, `--git` |
| `contract` | Show per-file zone rules, decisions, LOC cap, symbols, co-change | `<FILE>`, `--format`, `--window-days`, `--git` |
| `map` | Render workspace zone topology and unowned units | `--format <text\|mermaid\|json>`, `--git` |
| `hook` | Fast-path agent hook gates | `<pre-edit\|pre-cmd\|post-audit\|session-start\|stop>`, `--block-exit-code`, `--input` |
| `init` | Deploy or drift-check 17 embedded harness templates | `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain` |
| `boundary` | Enforce zone DAG, `ARCH-LEAK-001`, SCC cycles, DDD, unsafe, frozen, locks | `--diff` \| `--full`, `--max-issues`, `--scope`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--write-baseline`, `--ignore-baseline`, `--strict-tools`, `--git` |
| `fast` | Run `boundary`, `fmt --check`, `clippy` JSON, `ast-grep` | `--workspace`, `--max-issues`, `--strict-tools`, `--git` |
| `verify` | Run `fast`, tests, `--doc`, `cargo doc`, refresh receipt | `--workspace`, `--max-fail-lines`, `--max-assert-chars`, `--max-issues`, `--strict-tools`, `--git` |
| `mutants` | Run `cargo mutants --in-diff` with `MUT-001..003` checks | `--mutants-jobs`, `--mutants-timeout`, `--max-mutants`, `--strict-verify`, `--strict-tools`, `--git` |
| `audit` | Cohesion, shotgun-surgery, hygiene, signals, optional Rattle review | `--touched-only` \| `--full-repo`, `--top`, `--max-hygiene`, `--window-days`, `--scip`, `--write-baseline` \| `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--format`, `--rattle`, `--with-local-slm`, `--require-slm`, `--fail-on-escalation`, `--fail-on-arch-warn`, `--emit-packet`, `--base-ref` |
| `deny` | Run `cargo deny check` with compressed output | `--strict-tools` |
| `check` | Tier 0 to Tier 2-D Rattle-Gate deterministic check | `--diff` \| `--staged` \| `--full`, `--fast-ast-only`, `--hook-exit-code` |
| `spec-lock` | Validate and lock optional Mermaid specs (`specs/*.mmd`) | `[SPECS...]` |
| `trust-lock` | Seal protected file hashes (including `boundaries.toml`) and baseline test lock | `--approve-test-removal <FILE::FN>` |
| `review` | Full Tier 0 to Tier 4 pipeline + governance warnings + optional local LLM & packet | `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--fail-on-escalation`, `--fail-on-arch-warn`, `--skip-mutants`, `--emit-packet <DIR>`, `--base-ref <REV>`, `--format <compact\|json\|markdown>` |

### Exit Codes

**Rattle commands (`check`, `spec-lock`, `trust-lock`, `review`, `audit --rattle`):**

| Code | Enum Variant | Meaning |
| :---: | :--- | :--- |
| `0` | `Pass` | All executed gates passed |
| `2` | `HookBlock` | Hook override block code (`--hook-exit-code`) |
| `10` | `TrustViolation` | Tier 0 trust-boundary, test-lock, or lint-bypass violation |
| `11` | `ClippyForbid` | Tier 1 forced Clippy or rustc violation |
| `12` | `ArchOrAntipattern` | Tier 2-A/2-B DAG, `RG-LEAK-001`, `WAIVER-EXPIRED`, TCB, cohesion, antipattern, or `--fail-on-arch-warn` |
| `13` | `HackOrWeakTest` | Tier 2-C reward-hacking trap or weak/orphan test |
| `14` | `MutationFailure` | Tier 2-C mutation test failure (`cargo-mutants`) |
| `15` | `MermaidMismatch` | Tier 2-D Mermaid pre-lock or graph-diff mismatch |
| `16` | `SlmEscalation` | Tier 3 SLM escalation with `--fail-on-escalation` |
| `64` | `ConfigOrCliError` | Invalid config schema or CLI argument error |
| `65` | `ToolMissing` | Required external binary missing |
| `66` | `SlmUnreachable` | Required local SLM server unreachable or SHA-256 verification failed |

**Standard harness gates (`scan`, `report`, `infer`, `vet`, `contract`, `map`, `init`, `boundary`, `fast`, `verify`, `mutants`, `audit`, `deny`, `hook`):**

| Code | Meaning |
| :---: | :--- |
| `0` | Gate passed, or `hook stop` approved via valid 3/3 `ESCALATION.json` |
| `1` | Architecture, lint, test, config, drift, `--fail-on-issues`, or privileged-flag violation |
| `2` | Hook block (`pre-edit`, `pre-cmd`, `stop`) or mutation failure (`MUT-001` / `MUT-002`) |

---

## Architecture, Security, Threat Model, and License

### Self-Enforced 5-Zone DAG

ArchGate enforces its own [boundaries.toml](boundaries.toml) with `[lints.rust] unsafe_code = "deny"` in `Cargo.toml`, Edition 2024 parent-child submodules, zero `mod.rs`, zero horizontal utility dumps, and every `src/*.rs` file under `800` lines (`168` files / `55,768` lines in `src/`; `18` files / `10,816` lines in `tests/`; largest file: `src/boundary.rs`, `708` lines).

| Zone | Modules | Allowed Dependencies | Intra-Zone |
| :--- | :--- | :--- | :---: |
| `L0_core` | `policy`, `workspace` | None | Allowed |
| `L1_syntax_vcs` | `vcs`, `graph` | `L0_core` | Forbidden |
| `L2_engines` | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | Forbidden |
| `L3a_analysis` | `cohesion`, `audit` | `L0_core` to `L2_engines` | `audit -> cohesion` |
| `L3b_shell` | `cli`, `main` | `L0_core` to `L3a_analysis` | Allowed |

### Security Controls

- **Agent lock mode (`ARCHGATE_AGENT=1`):** Locks tests and config and rejects `--unlock-config`, `--snapshot-update`, `--write-baseline`, and `init --force`.
- **Canonical path jail:** Resolves uncreated targets against their deepest existing canonical ancestor, blocking `..` escapes, symlinks, and Windows NTFS junctions into protected files.
- **Processless command firewall:** Scans quoted segments, piped shells, `eval`, command substitutions, compiler-bypass env vars (`RUSTFLAGS`, `RUSTC_WRAPPER`), redirections, and nested `-c`/`-e` scripts up to depth 4.
- **3/3 stop circuit breaker:** Blocks termination until `.archgate/verified_receipt.json` matches current `HEAD` and `tree_sha256`; allows escalation only via valid `.agents/.state/ESCALATION.json` after 3 consecutive failures.
- **Index-clean VCS diffs:** Uses a temporary `GIT_INDEX_FILE` copy so `.git/index` SHA-256 stays unchanged.

### Threat Model and Explicit Non-Goals

| Non-Goal / Limit | Why Static + Optional Local LLM Cannot Decide | Owner |
| :--- | :--- | :--- |
| Domain boundary soundness & temporal decomposition | Static tools enforce *declared* boundaries and flag factual smells, not whether two modules *should* be merged or split | Frontier LLM review + human owner |
| Business formula and specification correctness | Wrong tax/discount constants paired with matching mistaken tests pass AST and mutation gates | Frontier LLM review + human domain owner |
| Non-type implementation leakage & runtime coupling | Raw `usize` alignment constants, shared DB tables, and string event topics leave no Rust type/crate edge | Frontier review + integration tests |
| General loop halting and distributed liveness | Input-dependent termination and consensus progress outside finite `specs/*.mmd` graphs are undecidable | Frontier review / Kani or TLA+ |
| External C/C++/GPU binaries and live DB schema drift | Memory corruption and external runtime drift outside Rust source cannot be observed statically | Integration tests and sanitizers (ASan/MSan) |
| Pre-existing compromised trust substrate | Weak tests or faulty `[[mutant_exceptions]]` committed before `trust-lock` | Human CODEOWNERS audit |

### Contributing and License

See [SPEC.md](SPEC.md) for rule specifications and schemas, [CONTRIBUTING.md](CONTRIBUTING.md) for contributor checks, [CHANGELOG.md](CHANGELOG.md) for release notes, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Dual-licensed under [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
