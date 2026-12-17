# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-17

### Added
- **Analyzer Hardening & Precision (KRui Dogfooding Feedback):**
  - Fixed `#[path = "..."]` module discovery in `graph` to follow `rustc` directory resolution (`parent_dir` vs `parent_dir/<stem>`), closing `FileRole::Unlinked` blind spots, and bumped `AST_CACHE_SCHEMA_VERSION` to `7`.
  - Isolated intra-crate `ARCH-002` module cycle detection per workspace package so shared module names across crates no longer create phantom cross-crate SCCs.
  - Refined `FAKE-TEST-002`/`003`/`005` (`test_assertions`, `test_checks`) to track runtime-guarded mutable bindings across blocks, allow non-discarded closure tail `matches!(...)`, and resolve multi-hop helper chains via monotone least fixed point while keeping anti-bypass checks strict.
  - Filtered `HYG-UNUSED-PRIV-PARAM-001` only when a `#[cfg]` sibling in the same file uses the parameter, refined `SIG-CALL-TRIANGLE-001` via mutation-flow awareness, and added structural `.len()` checkpoint rollback detection (direct and stack `push`/`pop`) for `SIG-POST-TRUNCATE-001`.
  - Added opt-in `allow_mod_rs = true` to `boundaries.toml`, surgical `rule:subkind` `[[waivers]]` matching across `boundary`, `audit`, and `vet`, and `hygiene_total` / `hygiene=N/total` cap transparency in `archgate scan`.
- **Architecture Inference (`infer`, `init --infer`):**
  - Automatically infers a layered zone DAG (`L0_core`, `L{k}_layer`, `L{k}_shell`, `L{k}_unsafe`) from Cargo workspace dependencies or intra-crate `use` edges via `tarjan_scc` SCC condensation.
  - Isolates crates containing production `unsafe` into dedicated `allow_unsafe = true` crate zones and reports detected cycles.
  - Added `--write` / `--force` / `--by <auto|crate|module>` on `archgate infer` and `--infer` on `archgate init` to generate starter `boundaries.toml` (respecting agent lock guards).
- **Spec-Code Drift Auditing (`vet`):**
  - Detects architectural drift across `boundaries.toml` and live code/VCS history: `VET-UNOWNED`, `VET-STALE-REF`, `VET-STALE-ALLOW`, `VET-ONE-WAY`, `VET-COCHANGE-CROSS-ZONE`, `VET-WAIVER-EXPIRED`, and `VET-WAIVER-UNUSED`.
- **Policy Governance & Rationale (`policy`, `boundary`):**
  - Added backward-compatible `boundaries.toml` governance fields: top-level `[[decisions]]` and `[[waivers]]` (with `expires = "YYYY-MM-DD"` UTC enforcement via `WAIVER-EXPIRED`), plus per-zone `rationale`, `decisions`, `forbid_reasons`, and `frozen = true`.
  - Enforces `ARCH-FROZEN-001` on edits touching frozen zones and enriches `ARCH-001` / `ARCH-UNSAFE-001` / `ARCH-FROZEN-001` diagnostics with `[why: ...]` decision/rationale provenance.
- **Agent Orientation Contracts & Maps (`contract`, `map`):**
  - Added `archgate contract <FILE>` returning zone lock status, allowed/forbidden zones and crates, decision statements, Dual-LOC status, exported `pub` symbols, downstream consumer zones, and top Git co-change partners.
  - Added `archgate map [--format text|mermaid|json]` rendering the workspace zone topology, flags (`frozen`, `unsafe`, `intra=off`), rationale, and unowned units.
- **Hook Architecture Enforcement (`hook session-start`, `hook pre-edit`, `templates/hooks.json`):**
  - Added `archgate hook session-start` to inject the workspace `archgate map` at session startup (supporting both Antigravity `injectSteps` envelopes with `workspacePaths` resolution and raw text output).
  - Upgraded `hook pre-edit` to run fast single-file in-memory AST + policy checks (`ARCH-FROZEN-001`, `ARCH-001`, `ARCH-UNSAFE-001`, `ARCH-LOC-001`) before edits land on disk.
- **Always Full-Scan Mode, Crate `allow_unsafe` & Standalone `scan` (since `0.1.0`):**
  - Upgrades default scopes for `boundary`, `fast`, `verify`, `audit`, and `hook stop` globally when `ARCHGATE_FULL_SCAN=1`, with `-FullScan` / `--full-scan` installer support.
  - Added `archgate scan [PATH]` standalone zero-footprint mode and crate-level `allow_unsafe = true` isolation (`SIG-UNSAFE-SURFACE-001`).

## [0.1.0] - 2026-12-14

### Added
- **5-Zone Architecture & Policy Engine (`policy`, `workspace`):**
  - `boundaries.toml` zone/dependency DAG configuration with automatic Zero-Config fallback for Rust workspaces (`application` vs `app_shell`) and strict fail-closed `--config <FILE>`.
  - Canonical Path Jail resolving uncreated paths via deepest on-disk ancestor canonicalization, blocking `..` traversal, symlinks, and Windows NTFS junctions targeting protected files.
  - Processless Git `head_oid` reader (supporting `.git` directories and worktree pointers) and deterministic `tree_sha256` receipt calculator.
- **Zero-Pollution VCS & AST Graph (`vcs`, `graph`):**
  - Isolated untracked diff extraction via temporary `GIT_INDEX_FILE` without mutating `.git/index`, plus No-Git snapshot/diff fallback via `similar`.
  - Dynamic `FileRole` (`Prod`, `Test`, `Unlinked`) module-tree walker and normalized append-only test-lock + Ironclad `syn` AST checker.
- **Processless Hook Firewall (`guard`):**
  - Fast-path `hook <pre-edit|pre-cmd|post-audit|stop>` endpoints bypassing workspace metadata load for sub-10ms pre-execution checks.
  - Write-once `.agents/.state/scope_contract.json` (`head_oid` pinned), command firewall (nested `-c`/`-e` recursion up to depth 4), and 3/3 `stop` circuit breaker with `.archgate/verified_receipt.json` and `.agents/.state/ESCALATION.json`.
- **Verification & Causal Compression (`boundary`, `compressor`, `scaffold`):**
  - `boundary` gate enforcing `ARCH-001` (crate/component DAGs, banned filenames, Ironclad AST), `ARCH-002` (`tarjan_scc` cycles), `DDD-001`, `SCOPE-002`, and `SCOPE-003`.
  - `fast`, `verify`, `mutants`, and `deny` runners compressing diagnostics to 3-byte `OK\n` on pass and capped causal-tier summaries on failure with `.archgate/last_fail.log` raw spill.
  - 17-file token-slim harness bundler via `archgate init` (`--check`, `--dry-run`, `--force`, `--toolchain`).
- **SCIP Cohesion, Git History & Audit (`scip`, `git_history`, `cohesion`, `audit`):**
  - Pure-Rust protobuf SCIP decoder (`prost`) with per-file `local N` scoping and `ReceiverAccess` signature AST classifier.
  - Git co-change matrix (`--numstat`, filtering bulk commits > 15 `.rs` files), HEAD-anchored `git log -L` hotspot correlation, and `git blame` age lookup.
  - `COH-001..004`, `SHOTGUN-HIDDEN`, `SHOTGUN-BOUNDARY`, `CHURN-HUB`, hygiene (`helper_shattering`, `single_consumer_shared`, `visibility_leak`, `allow_debt`), and unidirectional `.archgate/baseline.json` ratcheting.
- **Empirical Token Compression Verified on Self-Dogfooding:**
  - `archgate boundary --full` + `archgate audit --full-repo --scip on` compresses full-repo context (`473,758 B` / `~118,440 tok`) to `130 B` (`~33 tok`, **99.97%** reduction).
  - `archgate fast --workspace` and `archgate verify --workspace` emit `OK\n` (`3 B` vs `186,078 B` raw Cargo/Nextest/Clippy/Doc JSON, **>99.99%** reduction).
