## Summary

<!-- Describe what this change does and why. -->

## Architectural Checklist

- [ ] No violations of the 5-Zone unidirectional DAG in `boundaries.toml`
- [ ] Every `.rs` file remains `<= 450` LOC (no `mod.rs`, no horizontal buckets such as `types.rs` / `errors.rs` / `utils.rs`)
- [ ] No `#[allow(...)]`, `todo!()`, `unimplemented!()`, or `std::env::set_var` / `remove_var`
- [ ] All verification gates pass locally:
  - [ ] `cargo fmt --all -- --check`
  - [ ] `cargo clippy --workspace --all-targets -- -D warnings`
  - [ ] `cargo nextest run --workspace --no-fail-fast`
  - [ ] `ast-grep scan` and `cargo deny check`
  - [ ] `./target/release/archgate --root . boundary --full`
  - [ ] `./target/release/archgate --root . verify --workspace`
  - [ ] `./target/release/archgate --root . audit --full-repo --scip auto --format agent`
