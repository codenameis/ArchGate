# Rust Edition 2024 Invariants
- Zero `unsafe`, zero `unwrap()`/`expect()`/`panic!()` in prod, zero `let_underscore_drop`.
- No `mod.rs` or horizontal buckets (`types.rs`, `errors.rs`, `utils.rs`, `helpers.rs`, `misc.rs`, `manager.rs`).
- Dual-LOC: prod `<= 450` LOC (`<= 600` router cap), total `<= 800` LOC; split passes into `pub(super)` submodules.
- Functions 15-45 lines (`<=80`), shallow nesting, `<=2` bools/struct, `<=1` bool param/fn; no loop front-shifts or short polling.
- Inside `loop { select! { ... } }`, keep `=>` LHS cancel-safe (no `read_exact`/`write_all` or multi-`.await` inline `async`).
- Assert real runtime postconditions; no constant-only or tautological assertions.
- Run `archgate fast` and `archgate verify` before concluding work.
