# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#architecture-security-threat-model-and-license)

**English** | [한국어](README.ko.md)

**A deterministic static architecture harness, trust-boundary gate, and context slicer for Rust Edition 2024 workspaces, with an optional local 3B SLM triage sidecar.**

ArchGate enforces repository integrity, compiler lints, layer DAGs, anti-evasion AST rules, and Mermaid design alignment inside a single native binary (`13.35 MB` / `13,995,520 B` stripped release build). Mechanical defects and reward-hacking attempts are rejected locally before any frontier LLM review runs. Every deterministic check executes without a language model or network connection; local semantic triage activates only when you pass `--with-local-slm` (or `--require-slm`) against a loopback OpenAI-compatible server.

- **Edition:** Rust 2024 (`rustc >= 1.100.1`)
- **Runtime:** Deterministic static core; optional loopback 3B SLM sidecar; no `build.rs`
- **License:** `MIT OR Apache-2.0`

---

## Pipeline Architecture

ArchGate routes changes through five ordered tiers so syntax, policy, and structural violations terminate early with 1-to-3-line diagnostics instead of flooding an agent context window.

```mermaid
flowchart LR
    Diff["Workspace Diff / Full Repo"] --> T0["Tier 0: Trust Lock<br/>RG-TRUST-001..004<br/>(exit 10)"]
    T0 --> T1["Tier 1: Forced Clippy<br/>RG-CLIPPY-001..008<br/>(exit 11)"]
    T1 --> T2["Tier 2-A/B/C/D: Static Graph<br/>DAG, TCB, COH, RUST, HACK, TEST, MMD<br/>(exit 12 / 13 / 15)"]
    T2 -->|violation| Reject["Tier 4: Inline Rejection<br/>1-3 lines, cap 10 + last_fail.log"]
    T2 -->|pass, deterministic| Pass["OK (3 bytes) / Optional Mutants (exit 14)"]
    T2 -->|pass, --with-local-slm| T3["Tier 3: Local 3B SLM Sidecar<br/>RG-SLM-001..004, 40-80 line slices<br/>loopback 127.0.0.1:8091"]
    T3 -->|escalated or TCB fail-closed| Packet["Tier 4: FrontierReviewPacket<br/>JSON + Markdown, <= 12,000 tok<br/>(exit 16 w/ --fail-on-escalation)"]
    T3 -->|all benign| Pass
```

- **Fail-closed ordering:** Tier 0 failures stop the pipeline before Clippy or static AST analysis runs.
- **Zero-trust verification substrate:** Protected configs, baseline `#[test]` functions, and assertion counts are verified against committed Git state and `.rattle-gate/trust.lock`.
- **Single-shot context slicing:** When `--with-local-slm` is enabled, only flagged 40-to-80-line slices paired with compiler-extracted `[STATIC_FACTS]` reach the local 3B model, and only escalated items plus callee signatures enter `FrontierReviewPacket`.

---

## Specification (Tier 0 to Tier 4)

The file-length hard cap is unified at **`<= 800` lines** (both production and total LOC) across `RG-COH-002`, `pre-edit`, and `audit` `file_bloat`. **`450` production LOC** remains the soft modularity target surfaced in `contract` guidance.

| Tier | Exit | Rule IDs | Scope |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | Trust substrate hashes, `Cargo.toml` lint locks, protected configs, baseline `#[test]` append-only lock, assertion monotonicity, forbidden inline `#[allow]` / `#[expect]` outside `[tcb]` |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | Forced `-D` flags injected via `CARGO_ENCODED_RUSTFLAGS` (paired with Tier 0 `RG-TRUST-004` blocking user-authored `#[allow]`/`#[expect]`): `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, excessive bools, complexity/lines/args, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-TCB-001`, `RG-COH-001..005` | Layer DAG and `tarjan_scc` cycles, `unsafe`/FFI/`asm!`/`static mut` TCB isolation with `// SAFETY:`, banned filenames (`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, `mod`), `800 LOC` / nesting `<= 4` / fan-out `<= 12`, private fields, enum delegation, tramp data and data clumps |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | Undeclared magic literals and hardcoded paths/URLs, noise constants (`ONE = 1`), multi-field `Deref`/`DerefMut`, stringly-typed state branches, `Box::leak`/`mem::forget`, `RefCell` misuse, wide `Arc<Mutex<T>>`, generic monomorphization bloat |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | `#[cfg(test)]` in prod bodies, `process::exit(0)` in test paths, test-fixture literal overfitting, hollow stubs, silent `Result::Err` swallowing, vacuous assertions, orphan tests, weak `.is_ok()`/`.is_some()` oracles, optional `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | Two-phase Mermaid (`specs/*.mmd`) validation: pre-lock syntax/mapping/reachability/dead-end/edge-budget checks, followed by bidirectional `Spec \ Code` and `Code \ Spec` graph diff |
| **Tier 3** | `16` | `RG-SLM-001..004` | Optional local 3B SLM triage on 40-to-80-line slices with `[STATIC_FACTS]`, strict JSON schema, and fail-closed TCB escalation |
| **Tier 4** | `0` / `16` | Output layer | Inline 1-to-3-line rejections (cap `10`, full log in `.rattle-gate/last_fail.log`) and self-contained `FrontierReviewPacket` (`.json` + `.md`, budget `<= 12,000` tokens) |

### Output Compression Profile

Measured on the ArchGate repository (`144` files / `47,873` LOC in `src/`; `161` files / `58,429` LOC across `src/` and `tests/`). Token estimates use `ceil(bytes / 4)` over UTF-8 `stdout + stderr`.

| Gate | Raw Input (`Bytes / Est. Tok`) | ArchGate Output | Reduction |
| :--- | ---: | ---: | ---: |
| **Source + Tests Context** (`161` files) | `1,942,335 B` (`~485,584`) | `157 B` (`~40` tok) | **99.99%** |
| **Fast Gate** (`cargo clippy --message-format=json`) | `91,676 B` (`~22,919`) | `3 B` (`OK\n`, `~1` tok) | **>99.99%** |
| **Full Verify Gate** (`fast` + tests + `--doc` + `cargo doc`) | `1,559,409 B` (`src/` raw) | `3 B` (`OK\n`, `~1` tok) | **>99.99%** |

---

## Installation and Quick Start

### Prebuilt Binary (Recommended)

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

### Build from Source (Rust `>= 1.100.1`, Edition 2024)

```bash
cargo install --locked --git https://github.com/codenameis/ArchGate
# or from a local checkout
cargo install --locked --path .
```

### Core Workflow

```bash
# 1. Infer a starter boundaries.toml DAG and deploy 17 harness templates
archgate infer --write
archgate init

# 2. Zero-footprint standalone scan on any Rust repo (no .archgate/ writes inside target)
archgate scan path/to/repo --clippy on

# 3. Fast and full verify gates (3-byte OK\n on pass, refreshes .archgate/verified_receipt.json)
archgate boundary --full
archgate fast --workspace
archgate verify --workspace

# 4. Rattle-Gate deterministic check (Tier 0-2D) and optional SLM review (Tier 3-4)
archgate trust-lock
archgate check --full
archgate review --with-local-slm --skip-mutants --emit-packet .rattle-gate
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

## Practical Usage Examples

### 1. Inline Rejection on Structural Violations (Tier 0 to Tier 2)

Passing runs return `OK` (`3` bytes) to preserve agent prompt caches. Violations return 1 to 3 lines per issue (capped at `10` inline; full log written to `.rattle-gate/last_fail.log`):

```text
$ archgate check --diff
[RG-COH-004] src/order/checkout.rs:142:11: external branching on domain enum 'PaymentState' outside 'src/order/state.rs' | fix: delegate variant behavior to a method on 'impl PaymentState'
```

### 2. Local 3B SLM Triage and Escalation Packet (Tier 3 and Tier 4)

Pass `--with-local-slm` to route only ambiguous semantic slices to the local 3B model while leaving clear `Option` defaults untouched:

```rust
// Skipped by static filter (Option default, not sent to SLM)
pub fn first_byte_or_zero(slice: &[u8]) -> u8 {
    slice.first().copied().unwrap_or(0)
}

// Escalated (RG-SLM-001: silent Result::Err swallow)
pub fn parse_payment_cents(raw: &str) -> u64 {
    raw.parse::<u64>().unwrap_or_default()
}

// Escalated (RG-SLM-004: off-by-one guard for 2-byte u16 read)
pub fn read_u16_le_buggy(buf: &[u8], idx: usize) -> Option<u16> {
    if idx >= buf.len() {
        return None;
    }
    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();
    // SAFETY: idx is strictly less than buf.len(), so reading a u16 is always in bounds.
    Some(unsafe { ptr.read_unaligned() })
}

// Passed (RG-SLM-004: overflow-free checked_add(2) + read_unaligned -> BENIGN)
pub fn read_u16_le_sound(buf: &[u8], idx: usize) -> Option<u16> {
    let end = idx.checked_add(2)?;
    if end > buf.len() {
        return None;
    }
    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();
    // SAFETY: checked_add(2) and end <= buf.len() guarantee 2 bytes are in bounds, and read_unaligned requires no alignment.
    Some(unsafe { ptr.read_unaligned() })
}
```

When defects are escalated, ArchGate exits `16` (with `--fail-on-escalation`) and emits a self-contained packet (`.rattle-gate/frontier_packet.json` and `frontier_packet.md`) containing only gate attestation, escalated slices, resolved signatures, and explicit review questions:

```bash
archgate review --with-local-slm --require-slm --skip-mutants --fail-on-escalation --emit-packet .rattle-gate
```

```text
ESCALATED slm=ESCALATED count=2 est_tokens=974
[UNSAFE_SAFETY_COMMENT_ALIGNMENT] src/ffi_buf.rs:1: VIOLATION (conf=0.97)
  Guard proves idx < buf.len(), but unsafe read_u16_le_buggy requires overflow-free byte bounds idx + 2 <= buf.len(); ...
[ERR_SWALLOW_VS_FALLBACK] src/lib.rs:7: VIOLATION (conf=0.95)
  `raw.parse::<u64>().unwrap_or_default()` silently converts domain financial input parse failures into a default zero...
```

When every precondition is proven (`read_u16_le_sound`), the run returns `OK slm=PASSED escalated=0` with exit code `0`.

### 3. Minimal `rattle-gate.toml` Layer Policy

Declare allowed layer directions, isolated TCB modules, and SLM behavior in one strict TOML file:

```toml
schema_version = "1.0"

[[layers]]
name = "domain"
modules = ["order", "pricing"]
allow_depends_on = []
role = "domain"

[[layers]]
name = "infra"
modules = ["db", "ffi_buf"]
allow_depends_on = ["domain"]
role = "infra"

[tcb]
allowed_modules = ["ffi_buf"]
require_safety_comment = true

[slm_sidecar]
endpoint = "http://127.0.0.1:8091/v1/chat/completions"
reasoning_budget = 384
```

---

## Optional Local SLM Sidecar (Tier 3)

The local SLM sidecar is loosely coupled and disabled by default. Without `--with-local-slm` or `--require-slm`, ArchGate never starts a model server and never makes HTTP calls.

### Hardware and Runtime Specification

- **Validated model:** `Nanbeige4.3-3B-Q4_K_M.gguf` (`2.60 GiB`)
- **Runtime:** `llama.cpp` `b13710` (`win-cuda-12.4-x64`, `models/llama-cpp/llama-server.exe`)
- **VRAM budget:** Fits inside a `6 GB` RTX 3060 Mobile GPU using `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384` (`~3.2 GiB` sidecar delta, `~5.1 GiB` peak total)
- **Integrity check:** Verifies GGUF SHA-256 against `slm_sidecar.expected_model_sha256` or `models/SHA256SUMS.txt` before autostart
- **Loopback enforcement:** Rejects non-loopback URLs (default `http://127.0.0.1:8091/v1/chat/completions`)

### Model Search Order

1. `[slm_sidecar].models_dir` in `rattle-gate.toml` (relative to `--root` or absolute)
2. `ARCHGATE_MODELS_DIR` environment variable
3. `<root>/models`
4. `~/.archgate/models` (`%USERPROFILE%\.archgate\models` on Windows)
5. `<ancestor>/models` up to 8 ancestors above the `archgate` executable

### Manual Server Control (`models/start-sidecar.ps1`)

For repeated review runs, keep the server warm instead of relying on per-command autostart and teardown:

```powershell
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action background -ContextSize 8192 -ReasoningBudget 384
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action status
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action stop
```

Supported actions: `start` (foreground), `background` (waits up to 45s for `/health`), `status`, and `stop`.

### Bounded Triage Tasks and Optional Full Thinking

| Rule ID | `task_kind` | Purpose | Default Cap | Escalation Rule |
| :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | Error swallowing vs. legitimate fallback | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | Borrow-evasion `.clone()` vs. justified copy | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Semantic hollow stub bypassing Def-Use | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` precondition vs. guard logic | `768` (`tcb_enable_thinking = true`, `--reasoning-budget 384`) | Fail-closed: `verdict != BENIGN` or `confidence < 0.85` |

Sampling is fixed at `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`, with strict JSON schema output. The `RG-SLM-004` rubric requires overflow-free byte bounds (`checked_add`/`checked_sub`), explicitly rejects wrapping `idx + N` and unsound `saturating_sub`, restricts `idx < slice.len()` to 1-element typed `&[T]` access, and requests honest calibrated confidence without hard-anchoring.

To enable thinking mode across all four tasks, raise `max_completion_tokens` and `timeout_ms` together (`loader.rs` enforces `reasoning_budget` in `-1..=65536`, completion caps `>= 1`, and `reasoning_budget < completion_cap` whenever thinking is enabled and `reasoning_budget > 0`):

```toml
[slm_sidecar]
enable_thinking = true
reasoning_budget = 384
max_completion_tokens = 768
tcb_max_completion_tokens = 768
timeout_ms = 30000
tcb_timeout_ms = 30000
```

---

## Configuration and CLI Reference

### Configuration Files

1. **`rattle-gate.toml`** (Tier 0 to Tier 4 policy, strict `deny_unknown_fields` validation; see [SPEC.md](SPEC.md) section 10.1):
   - Core sections: `[workspace]`, `[trust_boundary]`, `[clippy_force]`, `[[layers]]`, `[tcb]`, `[cohesion]`, `[rust_antipatterns]`, `[reward_hacking]`, `[mutation]`, `[[mutant_exceptions]]`, `[mermaid]`, `[slm_sidecar]`, `[frontier_packet]`.
   - Key defaults (`src/policy/rattle_config/defaults.rs`): `max_prod_loc = 800`, `max_total_loc = 800`, `cognitive_complexity_max = 15`, `fn_lines_max = 80`, `fn_args_max = 5` (note: `clippy.toml` and `templates/clippy.toml` set `too-many-arguments-threshold = 6`), `context_size = 8192`, `max_input_tokens = 6144`, `reasoning_budget = 384`, `tcb_timeout_ms = 30000`, `max_completion_tokens = 256`, `tcb_max_completion_tokens = 768`, `max_packet_tokens = 12000`.
   - When `rattle-gate.toml` is absent, ArchGate adapts `boundaries.toml` automatically.
2. **`boundaries.toml`** (Zone DAG and governance contracts; see [boundaries.toml](boundaries.toml)):
   - `[[zones]]` with `allow_depends_on`, `allow_intra_zone`, `allow_unsafe`, and `frozen = true` (`ARCH-FROZEN-001`).
   - `rationale`, `forbid_reasons`, and top-level `[[decisions]]` attach `[why: ...]` provenance to diagnostics, `contract`, and `map`.
   - `[[waivers]]` declare scoped exceptions (`rule`, `scope` glob, `reason`, optional UTC `expires = "YYYY-MM-DD"`).
3. **`.agents/.state/scope_contract.json`** (write-once per commit anti-shotgun contract):
   - Requires exact current `head_oid` and concrete `allowed_files` paths (no `*` wildcards); blocks edits outside the contract above 5 files.

### Global Flags

- `--root <DIR>`: Target workspace root (default: `.`)
- `--config <FILE>`: Explicit `boundaries.toml` or `rattle-gate.toml` path (fails closed if missing)
- `--baseline <FILE>`: External baseline JSON path
- `--offline`: Passes `--offline --locked` to Cargo tools and `CARGO_NET_OFFLINE=true` to `rust-analyzer`
- `--stateless`: Disables on-disk AST caches and `.archgate/` log or receipt writes

### Subcommands (All 17)

| Subcommand | Purpose | Key Flags |
| :--- | :--- | :--- |
| `scan` | Zero-footprint standalone `boundary` + `audit` scan | `[PATH]`, `--diff`, `--no-cache`, `--format`, `--checks`, `--scip`, `--git`, `--clippy` |
| `infer` | Infer layered zone DAG from Cargo/`use` graph | `--write`, `--force`, `--by <auto\|crate\|module>`, `--git` |
| `vet` | Audit `boundaries.toml` vs. code/history drift | `--format`, `--window-days`, `--git` |
| `contract` | Show per-file zone rules, decisions, LOC cap, symbols, co-change | `<FILE>`, `--format`, `--window-days`, `--git` |
| `map` | Render workspace zone topology and unowned units | `--format <text\|mermaid\|json>`, `--git` |
| `hook` | Fast-path agent hook gates | `<pre-edit\|pre-cmd\|post-audit\|session-start\|stop>`, `--block-exit-code`, `--input` |
| `init` | Deploy or drift-check 17 embedded harness templates | `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain` |
| `boundary` | Enforce zone DAG, SCC cycles, DDD, unsafe, frozen, locks | `--diff` \| `--full`, `--max-issues`, `--scope`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--write-baseline`, `--ignore-baseline`, `--strict-tools`, `--git` |
| `fast` | Run `boundary`, `fmt --check`, `clippy` JSON, `ast-grep` | `--workspace`, `--max-issues`, `--strict-tools`, `--git` |
| `verify` | Run `fast`, tests, `--doc`, `cargo doc`, refresh receipt | `--workspace`, `--max-fail-lines`, `--max-assert-chars`, `--max-issues`, `--strict-tools`, `--git` |
| `mutants` | Run `cargo mutants --in-diff` with `MUT-001..003` checks | `--mutants-jobs`, `--mutants-timeout`, `--max-mutants`, `--strict-verify`, `--strict-tools`, `--git` |
| `audit` | Cohesion, shotgun-surgery, hygiene, signals, optional Rattle review | `--touched-only` \| `--full-repo`, `--top`, `--max-hygiene`, `--window-days`, `--scip`, `--write-baseline` \| `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--format`, `--rattle`, `--with-local-slm`, `--require-slm`, `--fail-on-escalation`, `--emit-packet`, `--base-ref` |
| `deny` | Run `cargo deny check` with compressed output | `--strict-tools` |
| `check` | Tier 0 to Tier 2-D Rattle-Gate deterministic check | `--diff` \| `--staged` \| `--full`, `--fast-ast-only`, `--hook-exit-code` |
| `spec-lock` | Validate and lock Mermaid specs (`specs/*.mmd`) | `[SPECS...]` |
| `trust-lock` | Seal protected file hashes and baseline test lock | `--approve-test-removal <FILE::FN>` |
| `review` | Full Tier 0 to Tier 4 pipeline + optional local SLM & packet | `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--fail-on-escalation`, `--skip-mutants`, `--emit-packet <DIR>`, `--base-ref <REV>`, `--format <compact\|json\|markdown>` |

### Exit Codes

**Rattle commands (`check`, `spec-lock`, `trust-lock`, `review`, `audit --rattle`):**

| Code | Enum Variant | Meaning |
| :---: | :--- | :--- |
| `0` | `Pass` | All executed gates passed |
| `2` | `HookBlock` | Hook override block code (`--hook-exit-code`) |
| `10` | `TrustViolation` | Tier 0 trust-boundary, test-lock, or lint-bypass violation |
| `11` | `ClippyForbid` | Tier 1 forced Clippy or rustc violation |
| `12` | `ArchOrAntipattern` | Tier 2-A/2-B DAG, TCB, cohesion, or Rust antipattern violation |
| `13` | `HackOrWeakTest` | Tier 2-C reward-hacking trap or weak/orphan test |
| `14` | `MutationFailure` | Tier 2-C mutation test failure (`cargo-mutants`) |
| `15` | `MermaidMismatch` | Tier 2-D Mermaid pre-lock or graph-diff mismatch |
| `16` | `SlmEscalation` | Tier 3 SLM escalation with `--fail-on-escalation` |
| `64` | `ConfigOrCliError` | Invalid config schema or CLI argument error |
| `65` | `ToolMissing` | Required external binary missing |
| `66` | `SlmUnreachable` | Required local SLM server unreachable or SHA-256 verification failed |

**Standard harness gates (`scan`, `infer`, `vet`, `contract`, `map`, `init`, `boundary`, `fast`, `verify`, `mutants`, `audit`, `deny`, `hook`):**

| Code | Meaning |
| :---: | :--- |
| `0` | Gate passed, or `hook stop` approved via valid 3/3 `ESCALATION.json` |
| `1` | Architecture, lint, test, config, drift, or privileged-flag violation |
| `2` | Hook block (`pre-edit`, `pre-cmd`, `stop`) or mutation failure (`MUT-001` / `MUT-002`) |

---

## Architecture, Security, Threat Model, and License

### Self-Enforced 5-Zone DAG

ArchGate enforces its own [boundaries.toml](boundaries.toml) with `[lints.rust] unsafe_code = "deny"` in `Cargo.toml`, Edition 2024 parent-child submodules, zero `mod.rs`, zero horizontal utility dumps, and every `src/*.rs` file under `800` lines (largest file: `src/boundary.rs`, `705` lines).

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

| Non-Goal / Limit | Why Static + 3B SLM Cannot Decide | Owner |
| :--- | :--- | :--- |
| Business formula and specification correctness | Wrong tax/discount constants paired with matching mistaken tests pass AST and mutation gates | Frontier LLM review + human domain owner |
| General loop halting and distributed liveness | Input-dependent termination and consensus progress outside finite `specs/*.mmd` graphs are undecidable | Frontier review / Kani or TLA+ |
| External C/C++/GPU binaries and live DB schema drift | Memory corruption and external runtime drift outside Rust source cannot be observed statically | Integration tests and sanitizers (ASan/MSan) |
| Pre-existing compromised trust substrate | Weak tests or faulty `[[mutant_exceptions]]` committed before `trust-lock` | Human CODEOWNERS audit |

### Contributing and License

See [SPEC.md](SPEC.md) for full rule specifications and schemas, [CONTRIBUTING.md](CONTRIBUTING.md) for contributor checks, [CHANGELOG.md](CHANGELOG.md) for release notes, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Dual-licensed under [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
