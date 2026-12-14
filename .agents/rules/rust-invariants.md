# Rust Edition 2024 Invariants
- Zero `unsafe`, zero `unwrap()`/`expect()`/`panic!()` in prod, zero `let_underscore_drop`.
- No `mod.rs` or horizontal buckets (`types.rs`, `errors.rs`, `utils.rs`, `helpers.rs`).
- Functions 15-45 lines (`<=80`), shallow nesting, `<=2` bools/struct, `<=1` bool param/fn.
- Assert real runtime postconditions; no constant-only or tautological assertions.
- Run `archgate boundary` and `archgate verify` before concluding work.
