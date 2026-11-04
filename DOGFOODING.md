# Dogfooding `cargo-cryptolint`

This document records scans of the author's own repositories to validate the
tool on real code.

## nova-slim

Repository: `/home/pawel/Work/cardano-foundation/nova-slim`
Remote: `https://github.com/paweljakubas/nova-slim.git`

`nova-slim` is a Rust implementation of Nova IVC with multiple commitment
schemes. It has two Rust crates: `prover` and `cli`.

### Commands

```console
cargo run --quiet -- --manifest-path /home/pawel/Work/cardano-foundation/nova-slim/prover/Cargo.toml --no-fail
cargo run --quiet -- --manifest-path /home/pawel/Work/cardano-foundation/nova-slim/cli/Cargo.toml --no-fail
```

### Findings summary

| Crate   | Files scanned | Findings | Rule |
|---------|--------------|----------|------|
| prover  | 19           | 41       | `rng-misuse/thread-rng` |
| cli     | 10           | 0        | — |

### Observations

- All 41 findings are `rand::thread_rng()` calls in the `prover` crate.
- The calls are concentrated in:
  - `src/bin/benchmark_nova.rs` and `src/bin/benchmark_synthetic.rs` (benchmark binaries)
  - `src/lib.rs` (mostly test helper functions and property-based test setup)
  - `src/nifs.rs` and `src/norm.rs` (some internal randomness for tests/prototyping)
- No `weak-hash/*`, `weak-cipher/*`, `weak-rsa/*`, or `weak-curve/*` findings
  were reported. This matches expectations: `nova-slim` uses modern elliptic
  curves and hash functions.

### Recommended action

1. Replace `thread_rng()` with `rand::rngs::OsRng` in any code path that could
   be used for real key or nonce generation.
2. For benchmark and test-only randomness, either:
   - keep `thread_rng()` and add an allowlist entry with `reason`, `expires`,
     and `ticket`, or
   - switch to `OsRng` anyway for consistency.

### Tool improvement noted

`cargo-cryptolint` currently excludes files under `tests/` when `--include-tests`
is not set, but it still scans `#[test]` functions and `#[cfg(test)]` blocks
inside `src/lib.rs`. A future improvement is to optionally skip `#[cfg(test)]`
items or `#[test]`-annotated functions when test code is excluded.

## bls

Repository: `/home/pawel/Work/cardano-foundation/bls`
Remote: `https://github.com/cardano-foundation/bls` (author's work lives in
`groth16-prover` and `trusted-setup` subdirectories).

*Scan pending — to be done in the next dogfooding step.*
