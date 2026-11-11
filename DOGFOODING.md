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

### Findings summary (v0.7.0)

| Crate   | Files scanned | Deny | Warn | Rule |
|---------|--------------|------|------|------|
| prover  | 19           | 41   | 2    | `rng-misuse/thread-rng` (CR007), `secret-lifecycle/taint-exposure` (CR014) |
| cli     | 10           | 0    | 0    | — |

### Observations

- All 41 deny findings are `rand::thread_rng()` calls in the `prover` crate.
- The calls are concentrated in:
  - `src/bin/benchmark_nova.rs` and `src/bin/benchmark_synthetic.rs` (benchmark binaries)
  - `src/lib.rs` (mostly test helper functions and property-based test setup)
  - `src/nifs.rs` and `src/norm.rs` (some internal randomness for tests/prototyping)
- The 2 warnings are `secret-lifecycle/taint-exposure` (CR014) findings on
  `seed.clone()` in `src/sumcheck.rs:1819` and `src/sumcheck.rs:1858`.
- No `weak-hash/*`, `weak-cipher/*`, `weak-rsa/*`, or `weak-curve/*` findings
  were reported. This matches expectations: `nova-slim` uses modern elliptic
  curves and hash functions.
- v0.7.0 adds cryptographic inventory with PQC scoring, constant-time
  side-channel detection, GitHub Actions annotations, and a CNSA 2.0 policy
  profile, on top of the v0.6.0 features. Raw counts are unchanged from v0.4.0.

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
Remote: `https://github.com/cardano-foundation/bls`

The author's work lives in the `groth16-prover` crate and the
`clis/trusted-setup` workspace.

### Commands

```console
cargo run --quiet -- --manifest-path /home/pawel/Work/cardano-foundation/bls/groth16-prover/Cargo.toml --no-fail
cargo run --quiet -- --manifest-path /home/pawel/Work/cardano-foundation/bls/clis/trusted-setup/Cargo.toml --no-fail
cargo run --quiet -- --manifest-path /home/pawel/Work/cardano-foundation/bls/clis/trusted-setup/macros/Cargo.toml --no-fail
```

### Findings summary (v0.7.0)

| Crate                        | Files scanned | Deny | Warn | Rule |
|------------------------------|--------------|------|------|------|
| groth16-prover               | 26           | 1    | 0    | `rng-misuse/thread-rng` (CR007) |
| clis/groth16                 | 9            | 0    | 0    | — |
| clis/trusted-setup           | 21           | 31   | 1    | `rng-misuse/thread-rng` (CR007), `rng-misuse/missing-cryptorng-bound` (CR008) |
| clis/trusted-setup/macros    | 1            | 0    | 0    | — |

### Observations

- 32 `rng-misuse/thread-rng` (CR007) findings are `rand::thread_rng()` calls.
- `groth16-prover`: a single call in `src/bin/benchmark_large_circuit.rs`.
- `clis/groth16` is clean: no cryptographic API misuse detected.
- `trusted-setup`: 31 calls spread across ceremony/phase2 code, especially
  `src/backend.rs` (11), `src/ceremony.rs`, `src/phase2.rs`, `src/prover.rs`,
  and the CLI drivers.
- `trusted-setup` also has one `rng-misuse/missing-cryptorng-bound` (CR008)
  warning: a generic RNG parameter that is not bounded by `CryptoRng`.
- No weak-hash/cipher/RSA/curve findings. `bls` uses modern pairing-friendly
  curves (BLS12-381) and SHA-256/BLAKE2b where appropriate.
- v0.7.0 output includes CWE codes, global toggles, import blocklist,
  cross-function taint analysis, AI fix/explanation fields, cryptographic
  inventory, and PQC readiness scoring, but counts remain the same as v0.4.0.

### Recommended action

1. Audit `trusted-setup/src/backend.rs`: 11 `thread_rng()` calls in a single
   file suggests a common helper or repeated pattern that should be centralized
   on `OsRng`.
2. For `groth16-prover/src/bin/benchmark_large_circuit.rs`, replace with
   `OsRng` or allowlist as benchmark-only.
3. Consider adding an allowlist for test-only RNG usage with a short expiry and
  ticket reference.

## amaru

Repository: `/tmp/amaru` (cloned from `https://github.com/pragma-org/amaru.git`)
Remote: `https://github.com/pragma-org/amaru.git`

`amaru` is an open-source Rust implementation of a Cardano node.

### Commands

```console
cargo run --quiet -- --manifest-path /tmp/amaru/Cargo.toml --no-fail
cargo run --quiet -- --manifest-path /tmp/amaru/Cargo.toml --inventory --no-fail
cargo run --quiet -- --manifest-path /tmp/amaru/Cargo.toml --recommendations cnsa-2.0 --no-fail
```

### Findings summary (v0.8.0)

| Authority                  | Files scanned | Deny | Warn | Info | Notable rules |
|----------------------------|---------------|------|------|------|---------------|
| nist-sp-800-131a (default) | 820           | 0    | 22   | 0    | `secret-lifecycle/*`, `pqc/classical-algorithm` (CR017), `rng-misuse/missing-cryptorng-bound` (CR008) |
| cnsa-2.0                   | 820           | 0    | 22   | 30   | `crypto-catalog/primitive` (CR021) flags Ed25519 and SHA-256 as transitional |

### Inventory summary (v0.8.0)

- 61 cryptographic primitives detected:
  - `hash`: 44 (43 BLAKE2b, 1 SHA-256)
  - `signature`: 17 (Ed25519)
- PQC readiness score: 72% (44 quantum-safe hashes, 17 quantum-vulnerable Ed25519 signatures)

### Observations

- No deny-level findings under the NIST default authority.
- The 22 warnings are concentrated in secret-lifecycle rules:
  - `secret-lifecycle/missing-zeroize` (CR013) on `GenerateRandomSeed`, KES
    `SecretKey`, VRF `SecretKey`/`SecretKeyError`/`WrappedSecretKey`.
  - `secret-lifecycle/insecure-debug` (CR010) and `insecure-clone` (CR011) on
    `GenerateRandomSeed` and VRF `SecretKeyError`.
  - `secret-lifecycle/taint-exposure` (CR014) on `secret_key.into()` in
    `src/aws.rs` and a `write!` display of a VRF secret key in `src/vrf/mod.rs`.
  - `secret-lifecycle/constant-time` (CR020) on UI key-code comparisons in
    `src/model/interaction.rs`, `src/model/key_aliases.rs`, and
    `src/model/prompt.rs`.
- `pqc/classical-algorithm` (CR017) warns about `Secp256k1` usage in
  `src/machine/error.rs` and `src/machine/runtime.rs`.
- `rng-misuse/missing-cryptorng-bound` (CR008) warns in simulator data
  generation helpers (`src/simulator/data_generation/*`).
- Under CNSA 2.0, the catalog-driven rule `crypto-catalog/primitive` (CR021)
  reports 30 info-level findings because Ed25519 and SHA-256 are transitional
  in that profile. Cardano consensus mandates Ed25519, so these would need to
  be documented or allowlisted rather than replaced.

### Recommended action

1. Review secret-lifecycle findings in `src/effects/random_effects.rs`,
   `src/kes/mod.rs`, and `src/vrf/mod.rs`; add `Zeroize`/`ZeroizeOnDrop` where
   secret bytes are held directly and avoid `Debug`/`Clone` on secret types.
2. Add `CryptoRng` bounds to simulator RNG helpers or document why
   non-cryptographic generators are acceptable there.
3. Document or allowlist Ed25519 usage as protocol-mandated when targeting
   CNSA 2.0.
4. Continue monitoring PQC roadmap for Cardano signature schemes.

## Cross-repo totals (v0.8.0)

| Repository | Deny | Warn | Info | Rules |
|------------|------|------|------|-------|
| nova-slim  | 41   | 2    | 0    | `rng-misuse/thread-rng` (CR007), `secret-lifecycle/taint-exposure` (CR014) |
| bls        | 32   | 1    | 0    | `rng-misuse/thread-rng` (CR007), `rng-misuse/missing-cryptorng-bound` (CR008) |
| amaru      | 0    | 22   | 30*  | `secret-lifecycle/*`, `pqc/classical-algorithm` (CR017), `crypto-catalog/primitive` (CR021)* |

\* The 30 info-level findings under `amaru` appear only with `--recommendations cnsa-2.0`.

## Tool improvement noted

`cargo-cryptolint` currently excludes files under `tests/` when `--include-tests`
is not set, but it still scans `#[test]` functions and `#[cfg(test)]` blocks
inside `src/lib.rs`. A future improvement is to optionally skip `#[cfg(test)]`
items or `#[test]`-annotated functions when test code is excluded.
