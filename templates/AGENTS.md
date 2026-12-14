# Agent Harness Rules
- Follow `.agents/rules/rust-invariants.md` and `boundaries.toml` strictly.
- Keep `>5` file edits gated by `.agents/.state/scope_contract.json` (with exact `head_oid`).
- Never use `todo!()`, `unimplemented!()`, `dbg!()`, `#[allow(...)]`, or `std::env::set_var`.
- Never weaken tests, delete fixtures, or edit protected config files.
- Run `cargo fmt --all -- --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.
- Escalate only after 3/3 stop failures via `.agents/.state/ESCALATION.json` (`failed_rule`).
