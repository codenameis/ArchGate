# Agent Harness Rules
- Prefer deterministic `archgate` gates (`fast`, `verify`, `audit`) over prose.
- Keep `>5` file edits gated by `.agents/.state/scope_contract.json` (with exact `head_oid`).
- Dual-LOC: keep prod code `<= 450` LOC (`600` max for single-point routers) and total file `<= 800` LOC with `#[cfg(test)]`.
- Split multi-pass modules into `src/<feature>/<pass>.rs` via `pub(super)`; zero `mod.rs` or horizontal buckets.
- Follow `.agents/rules/rust-invariants.md` and `boundaries.toml` strictly.
- Never use `todo!()`, `unimplemented!()`, `dbg!()`, `#[allow(...)]`, Tier-1 `#[expect]`, or `std::env::set_var`.
- Never weaken tests (Append-Only), delete fixtures, or edit protected config files.
- Run `archgate fast` after edits and `archgate verify` before stopping; audit via `archgate audit --touched-only`.
- Escalate only after 3/3 stop failures via `.agents/.state/ESCALATION.json` (`failed_rule`).
