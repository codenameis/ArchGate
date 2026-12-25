# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#contributing-and-license)

**English** | [한국어](README.ko.md)

**A deterministic static architecture harness, trust-boundary gate, and context slicer for Rust Edition 2024 workspaces, with an optional local 3B SLM triage sidecar.**

ArchGate enforces repository integrity, compiler lints, layer DAGs, anti-evasion AST rules, and Mermaid design alignment inside a single native binary (`13.35 MB` / `13,995,520 B` stripped release build). Mechanical defects and reward-hacking attempts are rejected locally before any frontier LLM review runs. Every deterministic check executes without a language model or network connection; local semantic triage activates only when you pass `--with-local-slm` (or `--require-slm`) against a loopback OpenAI-compatible server.

- **Edition:** Rust 2024 (`rustc >= 1.100.1`)
- **Runtime:** Deterministic static core; optional loopback 3B SLM sidecar via `--with-local-slm`; no `build.rs`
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
- **Single-shot context slicing:** When `--with-local-slm` is enabled, only flagged 40-to-80-line code slices paired with compiler-extracted `[STATIC_FACTS]` reach the local 3B model, and only escalated items plus callee signatures enter `FrontierReviewPacket`.

---

## Measured Benchmarks

Measured on the ArchGate repository itself (`144` `.rs` files / `47,873` LOC / `1,559,409 B` in `src/`; `161` files / `58,429` LOC / `1,942,335 B` across `src/` and `tests/`) with `rustc 1.100.1`, `rust-analyzer 1.100.1`, `cargo-nextest 0.9.152`, `ast-grep 0.51.4`, `cargo-deny 0.22.3`, and `cargo-mutants 27.1.0`.

> Token estimates use `ceil(bytes / 4)` over combined UTF-8 `stdout + stderr`.

### Gate Output Compression

| Workflow | Baseline (`Bytes / Est. Tok`) | ArchGate (`Bytes / Est. Tok`) | Reduction | Elapsed |
| :--- | ---: | ---: | ---: | ---: |
| **Source + Tests Context** (`161` files) | `1,942,335 B` (`~485,584`) | `157 B` (``~40``) | **99.99%** | `40.96s` |
| **Fast Gate** (`cargo clippy --message-format=json`) | `91,676 B` (`~22,919`) | `3 B` (``~1``) | **>99.99%** | `10.32s` |
| **Full Verify Gate** (`fast` + `242/242` tests + `--doc` + `cargo doc`) | `1,559,409 B` (`src/` raw) | `3 B` (``~1``) | **>99.99%** | `74.0s` |

### Self-Audit Precision (Before vs. After Phase 1 & Phase 2 Tuning)

Evaluated with `archgate check --full` against `ArchGate` using the standalone Rattle configuration (`fn_args_max = 6` aligned to repository `clippy.toml`, `max_prod_loc = 800`, `max_total_loc = 800`).

| Check / Rule ID | Before (`629bbe2`) | After (`0ae3b5e`) | Current (Phase 1+2) | Note |
| :--- | ---: | ---: | ---: | :--- |
| `E0453` (`RG-CLIPPY-008`) | `1,680` | `0` | `0` | `-D` lint enforcement + Tier 0 `RG-TRUST-004` |
| `RG-CLIPPY-007` | masked | `106` | `0` in `src/` (`4` in `tests/`) | 6 complexity + 42 in-scope 6-arg refactors; `fn_args_max = 6` |
| `RG-COH-005` (Tramp Data / Clumps) | `49` | `582` | `139` | Module-qualified keys, `&mut` sinks, opaque handle filter |
| `RG-HACK-005` (Silent swallow) | `319` | `82` | `82` | `Option` fallbacks excluded from `Result` swallow gate |
| `RG-HACK-004` (Hollow stub) | `0` | `15` | `0` | Control-flow & mutation visitor added |
| `RG-HACK-003` (Test literal cross-match) | `0` | `4` | `0` | Production `const` literals and assert helpers excluded |
| `RG-COH-004` (External enum match) | `51` | `16` | `0` | `open_enums` DTO/error enums declared |
| `RG-COH-003` (Pub struct field) | `797` | `299` | `142` | `public_value_structs` registered |
| `RG-COH-002` (LOC / nesting / fan-out) | `39` | `25` | `21` | Unified `800 LOC` hard cap (`450 LOC` soft target) |
| `RG-RUST-001` (Magic literal) | `147` | `122` | `87` | Submodule role resolution fixed |
| `RG-RUST-004` (Stringly-typed) | `18` | `17` | `8` | `ingress_parser` submodule role fixed |
| `RG-TEST-002` (Orphan test) | `14` | `0` | `0` | `Stmt::Macro` false positives cleared |
| `RG-COH-001` (Banned module name) | `1` | `0` | `0` | Zero horizontal dump filenames |

### Live RTX 3060 Mobile SLM Verification (`Nanbeige4.3-3B-Q4_K_M`, Post-Fix)

Measured on `NVIDIA GeForce RTX 3060 Laptop GPU` (`6,144 MiB` total VRAM, `1,954 -> 5,181 MiB`, `boot 2.09s`, `ORPHAN_LLAMA=0`) with `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384` against a 30-case balanced dataset (`15 VIOLATION / 15 BENIGN`):

| Mode | Acc | EscAcc | FPR | FNR / EscFNR | Cited | FB | `T4_TCB` | `T4_zero_conf` | p50 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A` (Before, no budget / old T4 rubric) | `73.3%` | `73.3%` | `53.3%` | `0.0% / 0.0%` | `100.0%` | `6` | `50.0%` (`FP 3`) | `0` | `2,958ms` |
| **`A_fixed` (Default Hybrid)** | **`83.3%`** | **`83.3%`** | **`33.3%`** | **`0.0% / 0.0%`** | **`100.0%`** | **`0`** | **`100.0%` (`6/6`)** | **`0`** | `3,058ms` |
| `B` (Before, budget `384` / old T4 rubric) | `80.0%` | `80.0%` | `40.0%` | `0.0% / 0.0%` | `100.0%` | `0` | `50.0%` (`FP 3`) | `1` | `10,867ms` |
| **`B_fixed` (Full Thinking Opt-in)** | **`93.3%`** | **`96.7%`** | **`6.7%`** | `6.7%` / **`0.0%`** | `93.3%` | **`0`** | `83.3%` (`FP 0, U 1`) | **`0`** | `10,607ms` |

*(In `B_fixed`, `S04_V3` returned `UNCERTAIN (0.35)` and escalated cleanly via fail-closed (`esc_fnr=0.0%`); `2` citation misses pointed at adjacent lines.)*

Installed `archgate.exe` end-to-end runs (autostart sidecar, `ORPHAN_LLAMA=0`):

| E2E Scenario | Exit / Elapsed | Packet Est. Tok | Observed SLM Outcome |
| :--- | :---: | :---: | :--- |
| `bug_fixture_v2` | `16` / `28.58s` | `974` | Benign `Option::unwrap_or(0)` omitted (`0` FP); `parse_payment_cents` `VIOLATION (conf=0.95, esc=True, cited=8)`; `read_u16_le_buggy` `VIOLATION (conf=0.97, esc=True, cited=2,5,6)` (`0` fallbacks) |
| `sound_tcb_fixture` | `0` / `24.91s` | `372` | `slm_status=PASSED`; `read_u16_le_sound` `BENIGN (conf=0.98, esc=False, cited=7)` |
| `ArchGate` self-review | `11` / `37.28s` | none | `0` hits in `src/`; blocked honestly on `4` locked `tests/integration/*.rs` `cognitive_complexity` hits |

---

## Verification Tiers (Tier 0 to Tier 4)

The file-length hard cap is unified at **`<= 800` lines** (both production and total LOC) across `RG-COH-002`, `pre-edit`, and `audit` `file_bloat`. **`450` production LOC** remains the soft modularity target surfaced in `contract` guidance.

| Tier | Exit | Rule IDs | Scope |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | Trust substrate hashes, `Cargo.toml` lint locks, protected configs, baseline `#[test]` append-only lock, assertion monotonicity, forbidden inline `#[allow]` / `#[expect]` outside `[tcb]` |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | Forced `-D` flags injected via `CARGO_ENCODED_RUSTFLAGS` (paired with Tier 0 `RG-TRUST-004` blocking user-authored `#[allow]`/`#[expect]`, while permitting proc-macro internal lints): `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, excessive bools, complexity/lines/args, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-TCB-001`, `RG-COH-001..005` | Layer DAG and `tarjan_scc` cycles, `unsafe`/FFI/`asm!`/`static mut` TCB isolation with `// SAFETY:`, banned filenames (`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, `mod`), `800 LOC` / nesting `<= 4` / fan-out `<= 12`, private fields, enum delegation, tramp data and data clumps |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | Undeclared magic literals and hardcoded paths/URLs, noise constants (`ONE = 1`), multi-field `Deref`/`DerefMut`, stringly-typed state branches, `Box::leak`/`mem::forget`, `RefCell` misuse, wide `Arc<Mutex<T>>`, generic monomorphization bloat |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | `#[cfg(test)]` in prod bodies, `process::exit(0)` in test paths, test-fixture literal overfitting, hollow stubs, silent `Result::Err` swallowing, vacuous assertions, orphan tests, weak `.is_ok()`/`.is_some()` oracles, optional `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | Two-phase Mermaid (`specs/*.mmd`) validation: pre-lock syntax/mapping/reachability/dead-end/edge-budget checks, followed by bidirectional `Spec \ Code` and `Code \ Spec` graph diff |
| **Tier 3** | `16` | `RG-SLM-001..004` | Optional local 3B SLM triage on 40-to-80-line slices with `[STATIC_FACTS]`, strict JSON schema, and fail-closed TCB escalation |
| **Tier 4** | `0` / `16` | Output layer | Inline 1-to-3-line rejections (cap `10`, full log in `.rattle-gate/last_fail.log`) and self-contained `FrontierReviewPacket` (`.json` + `.md`, budget `<= 12,000` tokens) |

---

## Quick Start and Installation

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

### Global Always-Full-Scan Mode (`ARCHGATE_FULL_SCAN=1`)

When `ARCHGATE_FULL_SCAN` is set to a truthy value (`1`, `true`, `yes`, `on`, `full`), default diff commands escalate to full-workspace scans unless overridden:

| Command | Default | With `ARCHGATE_FULL_SCAN=1` | Override |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` | `--full` | `--diff` |
| `archgate fast` | dirty packages | `--workspace` | `-` |
| `archgate verify` | dirty + rdeps | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff boundary | full boundary | `-` |

### Core Workflow

```bash
# 1. Infer a starter boundaries.toml DAG (or scaffold 17 harness templates with init --infer)
archgate infer --write
archgate init

# 2. Standalone zero-footprint scan on any Rust repo (no .archgate/ writes inside target)
archgate scan path/to/repo --clippy on

# 3. Legacy fast & verify gates (3-byte OK\n on pass, updates .archgate/verified_receipt.json)
archgate boundary --full
archgate fast --workspace
archgate verify --workspace

# 4. Rattle-Gate deterministic check (Tier 0-2D) and optional SLM review (Tier 3-4)
archgate trust-lock
archgate check --full
archgate review --with-local-slm --skip-mutants --emit-packet .rattle-gate
```

---

## Optional Local SLM Sidecar (Tier 3)

The local SLM sidecar is loosely coupled and disabled by default. Without `--with-local-slm` or `--require-slm`, ArchGate never starts a model server and never makes HTTP calls.

### Hardware Target and Runtime

- **Validated model:** `Nanbeige4.3-3B-Q4_K_M.gguf` (`2,793,675,360 B`, `2.60 GiB`)
- **Runtime:** `llama.cpp` `b13710` (`win-cuda-12.4-x64`, `models/llama-cpp/llama-server.exe`)
- **VRAM profile:** Fits inside a `6 GB` RTX 3060 Mobile GPU using `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384` (`1,954 -> 5,181 MiB`, `+3,227 MiB` delta, `814 MiB` free, `2.09s` cold load)
- **Integrity check:** Before autostart, ArchGate verifies the GGUF SHA-256 against `slm_sidecar.expected_model_sha256` or `models/SHA256SUMS.txt` and refuses to load unverified weights.
- **Loopback enforcement:** The client permits loopback endpoints only (`http://127.0.0.1:8091/v1/chat/completions` by default).

### Model Search Order

ArchGate locates `llama-cpp/llama-server.exe` and `Nanbeige4.3-3B-Q4_K_M.gguf` in this order:

1. `[slm_sidecar].models_dir` in `rattle-gate.toml` (relative to `--root` or absolute)
2. `ARCHGATE_MODELS_DIR` environment variable
3. `<root>/models`
4. `~/.archgate/models` (`%USERPROFILE%\.archgate\models` on Windows)
5. `<ancestor>/models` up to 8 ancestors above the `archgate` executable

### Manual Sidecar Lifecycle (`models/start-sidecar.ps1`)

For repeated review runs, you can pre-warm the server instead of relying on per-command autostart and teardown:

```powershell
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action background -ContextSize 8192 -ReasoningBudget 384
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action status
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action stop
```

Supported actions: `start` (foreground), `background` (waits up to 45s for `/health`), `status`, and `stop`.

### Bounded Triage Tasks and Fail-Closed Rules

| Rule ID | `task_kind` | Purpose | Default Token Cap | Escalation Rule |
| :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | Error swallowing vs. legitimate fallback | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | Borrow-evasion `.clone()` vs. justified copy | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Semantic hollow stub bypassing Def-Use | `256` | `VIOLATION` and `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` precondition vs. guard logic | `768` (`tcb_enable_thinking = true`, `--reasoning-budget 384`) | Fail-closed: `verdict != BENIGN` or `confidence < 0.85` |

Sampling is fixed at `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`, with strict JSON schema output. The `RG-SLM-004` rubric mandates overflow-free byte bounds (`checked_add`/`checked_sub`), explicitly rejects wrapping `idx + N` and unsound `saturating_sub`, restricts `idx < slice.len()` to 1-element typed `&[T]` access, and requests honest calibrated confidence without hard-anchoring. Ambiguous non-TCB results (`UNCERTAIN` or low confidence) are recorded in `.rattle-gate/slm_audit.jsonl` rather than escalating to the frontier packet.

To opt into full thinking mode across all four tasks (`B_fixed` profile, `93.3%` raw / `96.7%` fail-closed escalation accuracy), set in `rattle-gate.toml` (`loader.rs` validates `reasoning_budget` in `-1..=65536`, completion caps `>= 1`, and `reasoning_budget < completion_cap` whenever thinking is enabled and `reasoning_budget > 0`):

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

## Configuration

ArchGate reads three complementary configuration files depending on the workflow:

1. **`rattle-gate.toml`** (Tier 0 to Tier 4 policy, strict `deny_unknown_fields` validation; see [SPEC.md](SPEC.md) section 10.1):
   - Core sections: `[workspace]`, `[trust_boundary]`, `[clippy_force]`, `[[layers]]`, `[tcb]`, `[cohesion]`, `[rust_antipatterns]`, `[reward_hacking]`, `[mutation]`, `[[mutant_exceptions]]`, `[mermaid]`, `[slm_sidecar]`, `[frontier_packet]`.
   - Notable defaults in `src/policy/rattle_config/defaults.rs`: `max_prod_loc = 800`, `max_total_loc = 800`, `cognitive_complexity_max = 15`, `fn_lines_max = 80`, `fn_args_max = 5` (note: `clippy.toml` and `templates/clippy.toml` set `too-many-arguments-threshold = 6`), `context_size = 8192`, `max_input_tokens = 6144`, `reasoning_budget = 384`, `tcb_timeout_ms = 30000`, `max_completion_tokens = 256`, `tcb_max_completion_tokens = 768`, `max_packet_tokens = 12000`.
   - When `rattle-gate.toml` is absent, ArchGate adapts `boundaries.toml` automatically.
2. **`boundaries.toml`** (Zone DAG and governance contracts; see [boundaries.toml](boundaries.toml)):
   - `[[zones]]` with `allow_depends_on`, `allow_intra_zone`, `allow_unsafe`, and `frozen = true` (`ARCH-FROZEN-001` blocks edits in `pre-edit` and `boundary`).
   - `rationale`, `forbid_reasons`, and top-level `[[decisions]]` attach `[why: ...]` provenance to diagnostics and `contract` / `map` output.
   - `[[waivers]]` declare scoped temporary exceptions (`rule`, `scope` glob, `reason`, optional UTC `expires = "YYYY-MM-DD"` enforced via `WAIVER-EXPIRED` and tracked by `vet`).
3. **`.agents/.state/scope_contract.json`** (write-once per commit anti-shotgun contract):
   - Requires exact current `head_oid` and concrete `allowed_files` paths (no `*` wildcards).
   - Blocks edits outside the contract when touching more than 5 files.

---

## CLI Subcommands and Exit Codes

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

**Rattle commands (`check`, `spec-lock`, `trust-lock`, `review`, and `audit --rattle`):**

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

## Self-Enforced Architecture, Security, Threat Model, and License

### Self-Enforced 5-Zone DAG

ArchGate enforces its own [boundaries.toml](boundaries.toml) with `[lints.rust] unsafe_code = "deny"` in `Cargo.toml` (not `#![forbid(unsafe_code)]`), Edition 2024 parent-child submodules, zero `mod.rs`, zero horizontal utility dumps, and every `src/*.rs` file kept under `800` lines (largest file: `src/boundary.rs`, `705` lines).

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

The following areas sit outside deterministic static gates and the local 3B SLM, and are intentionally routed to a single frontier LLM review or human owner approval:

| Non-Goal / Limit | Why Static + 3B SLM Cannot Decide | Owner |
| :--- | :--- | :--- |
| Business formula and specification correctness | Wrong tax/discount constants paired with matching mistaken tests pass AST and mutation gates | Frontier LLM review + human domain owner |
| General loop halting and distributed liveness | Input-dependent termination and consensus progress outside finite `specs/*.mmd` graphs are undecidable | Frontier review / Kani or TLA+ |
| External C/C++/GPU binaries and live DB schema drift | Memory corruption and external runtime drift outside Rust source cannot be observed statically | Integration tests and sanitizers (ASan/MSan) |
| Pre-existing compromised trust substrate | Weak tests or faulty `[[mutant_exceptions]]` committed before `trust-lock` | Human CODEOWNERS audit |

### Contributing and License

See [SPEC.md](SPEC.md) for full rule specifications and schemas, [CONTRIBUTING.md](CONTRIBUTING.md) for contributor checks, [CHANGELOG.md](CHANGELOG.md) for release notes, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Dual-licensed under [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
