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

## Rule Specification (Tier 0 to Tier 4)

The hard file-length cap is unified at **`<= 800` lines** (both production and total LOC) across `RG-COH-002`, `pre-edit`, and `audit` `file_bloat`. **`450` production LOC** remains the soft modularity target.

| Tier | Exit | Rule IDs | Scope |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | Trust-substrate SHA-256 hashes (including `boundaries.toml`), `Cargo.toml` lint locks, baseline `#[test]` append-only lock, assertion monotonicity, forbidden `#[allow]` / `#[expect]` outside `[tcb]` |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | Forced `-D` flags injected via `CARGO_ENCODED_RUSTFLAGS`: `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, excessive bools, complexity/lines/args, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-LEAK-001` (`ARCH-LEAK-001`), `RG-TCB-001`, `RG-COH-001..005` | Layer DAG & intra-zone rules (including `PatStruct`/`PatTupleStruct` pattern paths), `tarjan_scc` cycles, `pub` API / `*Error` forbidden-crate & disallowed-zone type leakage (module-scoped `use` alias resolution), `unsafe`/FFI/`asm!`/`static mut` TCB isolation, banned filenames (`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, `mod`), `800 LOC` / nesting `<= 4` / fan-out `<= 12`, private fields, enum delegation, tramp data and data clumps |
| **Tier 2-A Warnings** | `0` / `12`\* | `ARCH-WARN-PASSTHROUGH`, `ARCH-WARN-BOUNDARY-SYNC`, `ARCH-WARN-BOUNDARY-DYN`, `ARCH-DENY-SYNC`, `WAIVER-EXPIRED` | Direct pass-through `pub fn` (excludes generic/`impl Trait` thin delegates and non-`self` transforms like `parse`/`trim`/`clone`), `Arc<Mutex>`/`Arc<RwLock>` and `Box<dyn Trait>` at `pub` boundaries (fn, method, trait, struct field, enum variant, type alias), `boundaries.toml` `forbid_crates` vs. `deny.toml` `[bans].deny` sync (ignoring version-pinned bans). \*Exits `12` on `WAIVER-EXPIRED` or with `--fail-on-arch-warn`. |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | Undeclared magic literals and hardcoded paths/URLs, noise constants (`ONE = 1`), multi-field `Deref`/`DerefMut`, stringly-typed state branches, `Box::leak`/`mem::forget`, `RefCell` misuse, wide `Arc<Mutex<T>>`, generic monomorphization bloat |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | `#[cfg(test)]` in prod bodies, `process::exit(0)` in test paths, test-fixture literal overfitting, hollow stubs, silent `Result::Err` swallowing, vacuous assertions, orphan tests, weak `.is_ok()`/`.is_some()` oracles, optional `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | Optional Mermaid (`specs/*.mmd`) validation (skipped automatically when no `.mmd` files exist): pre-lock syntax/mapping/reachability/dead-end/edge-budget checks, bidirectional `Spec \ Code` and `Code \ Spec` diff |
| **Tier 3** | `16` | `RG-SLM-001..004` | Optional loopback LLM triage on 40-to-80-line slices with `[STATIC_FACTS]`, strict JSON schema, mandatory `xhigh` reasoning, and fail-closed TCB escalation |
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
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | Borrow-evasion `.clone()` vs. justified copy | `4096` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Semantic hollow stub bypassing Def-Use | `4096` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` precondition vs. guard logic | `4096` | Fail-closed: `verdict != BENIGN` or `confidence < 0.85` |

Default sampling and budgets (`src/policy/rattle_config/defaults.rs`): `model = "qwen4-35b-a3b-opencode"`, `context_size = 16384`, `max_input_tokens = 6144`, `reasoning_budget = 3072`, `reasoning_effort = "xhigh"`, `fit_target_mib = 1024`, `max_slices_per_audit = 8`, `timeout_ms = 240000`, `tcb_timeout_ms = 300000`, `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`.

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
