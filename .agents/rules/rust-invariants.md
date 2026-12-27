# Rust Edition 2024 Invariants
- Zero `unsafe`, zero `unwrap()`/`expect()`/`panic!()` in prod, zero `let_underscore_drop`.
- No `mod.rs`, horizontal buckets (`types/errors/utils/helpers/misc/manager/aux/ext/ops.rs`), or `_part*/_wave*` chunk files; merge sibling cycles (`A <-> B`).
- Circuit-breaker LOC: prod `<= 800` LOC, total `<= 1,100` LOC with inline `#[cfg(test)]`; do not split cohesive `< 500` prod LOC modules.
- Avoid God structs (`>= 10` orthogonal fields / `>= 30` `&mut self`), 3+-hop pass-through wrappers, and 1:1 mirror DTOs.
- Top-Down layout (API/entry in top 40 lines -> core flow -> private helpers); functions `20-80` lines (`<= 120` flat `match`, complexity `<= 20`), `<= 2` bools/struct, `<= 1` bool param/fn.
- Inside `loop { select! { ... } }`, keep `=>` LHS cancel-safe (no `read_exact`/`write_all` or multi-`.await` inline `async`).
- Assert real runtime postconditions; no constant-only or tautological assertions.
- Run `archgate fast` and `archgate verify` before concluding work.
