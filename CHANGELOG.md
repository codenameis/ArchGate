# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Always Full-Scan Mode (`ARCHGATE_FULL_SCAN=1`):** Upgrades default scopes for `boundary` (`--full`), `fast` (`--workspace`), `verify` (`--workspace`), `audit` (`--full-repo`), and `hook stop` (`--full`) globally across projects while respecting explicit `--diff` / `--touched-only` overrides.
- Global environment configuration support (`-FullScan` in `scripts/install.ps1`, `--full-scan` in `scripts/install.sh`).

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
