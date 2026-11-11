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

### Findings summary (v0.9.0)

| Crate   | Files scanned | Deny | Warn | Info | Notable rules |
|---------|--------------|------|------|------|---------------|
| prover  | 19           | 41   | 7    | 0    | `rng-misuse/thread-rng` (CR007), `memory-hygiene/static-secret` (CR022), `memory-hygiene/secret-to-growable-buffer` (CR024), `secret-lifecycle/taint-exposure` (CR014) |
| cli     | 10           | 0    | 1    | 0    | `secret-lifecycle/taint-exposure` (CR014) |

### Observations

- All 41 deny findings are `rand::thread_rng()` calls in the `prover` crate.
- The calls are concentrated in:
  - `src/bin/benchmark_nova.rs` and `src/bin/benchmark_synthetic.rs` (benchmark binaries)
  - `src/lib.rs` (mostly test helper functions and property-based test setup)
  - `src/nifs.rs` and `src/norm.rs` (some internal randomness for tests/prototyping)
- New v0.9.0 memory-hygiene rules fire in the `prover` crate:
  - `memory-hygiene/static-secret` (CR022) on two static secret-like values.
  - `memory-hygiene/secret-to-growable-buffer` (CR024) on three conversions of
    secret bytes to `Vec`/ `String`.
- `secret-lifecycle/taint-exposure` (CR014) now also catches the `cli` crate,
  and the prover warnings include `seed.clone()` and related exposures in
  `src/sumcheck.rs`.
- No `weak-hash/*`, `weak-cipher/*`, `weak-rsa/*`, or `weak-curve/*` findings
  were reported. This matches expectations: `nova-slim` uses modern elliptic
  curves and hash functions.
- v0.9.0 extends the catalog with ANSSI/SOGIS/PCI-DSS/ENISA/Mozilla authorities,
  adds memory-hygiene and primitive-misuse rules, expands taint sinks, adds
  AI fallback, hardened policy profiles, markdown output, and baseline diff.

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

### Findings summary (v0.9.0)

| Crate                        | Files scanned | Deny | Warn | Info | Rule |
|------------------------------|--------------|------|------|------|------|
| groth16-prover               | 26           | 1    | 0    | 0    | `rng-misuse/thread-rng` (CR007) |
| clis/groth16                 | 9            | 0    | 0    | 0    | — |
| clis/trusted-setup           | 21           | 31   | 1    | 0    | `rng-misuse/thread-rng` (CR007), `rng-misuse/missing-cryptorng-bound` (CR008) |
| clis/trusted-setup/macros    | 1            | 0    | 0    | 0    | — |

### Observations

- 32 `rng-misuse/thread-rng` (CR007) findings are `rand::thread_rng()` calls.
- `groth16-prover`: a single call in `src/bin/benchmark_large_circuit.rs`.
- `clis/groth16` is clean: no cryptographic API misuse detected.
- `trusted-setup`: 31 calls spread across ceremony/phase2 code, especially
  `src/backend.rs` (11), `src/ceremony.rs`, `src/phase2.rs`, `src/prover.rs`,
  and the CLI drivers.
- `trusted-setup` also has one `rng-misuse/missing-cryptorng-bound` (CR008)
  warning: a generic RNG parameter that is not bounded by `CryptoRng`.
- No weak-hash/cipher/RSA/curve or memory-hygiene findings. `bls` uses modern
  pairing-friendly curves (BLS12-381) and SHA-256/BLAKE2b where appropriate.
- v0.9.0 did not introduce new findings here, but the expanded catalog and
  taint sinks are available for stricter policies.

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

### Findings summary (v0.9.0)

| Authority                  | Files scanned | Deny | Warn | Info | Notable rules |
|----------------------------|---------------|------|------|------|---------------|
| nist-sp-800-131a (default) | 820           | 0    | 45   | 11   | `secret-lifecycle/*`, `memory-hygiene/*`, `primitive-misuse/static-nonce` (CR030), `pqc/classical-algorithm` (CR017), `crypto-catalog/primitive` (CR021) |
| cnsa-2.0                   | 820           | 291  | 45   | 1    | `crypto-catalog/primitive` (CR021) flags Ed25519/SHA-256 as forbidden, plus the rules above |

### Inventory summary (v0.9.0)

- 460 cryptographic primitives detected:
  - `cipher`: 204 (AES-CBC/CTR/ECB references in Plutus crypto builtins)
  - `hash`: 54 (BLAKE2b, SHA-256)
  - `signature`: 202 (BLS12-381, Ed25519, secp256k1)
- Approval breakdown under NIST default: 247 approved, 9 transitional, 204 forbidden
- PQC readiness score: 56% (258 quantum-safe hashes/ciphers, 202 quantum-vulnerable signatures)

### Observations

- No deny-level findings under the NIST default authority.
- The 45 warnings now include new v0.9.0 rule categories:
  - `primitive-misuse/static-nonce` (CR030): 7 static nonce/IV constants in
    Plutus builtin and VRF code.
  - `memory-hygiene/static-secret` (CR022): 5 static/const secret-like values.
  - `memory-hygiene/secret-forgotten` (CR023) and
    `memory-hygiene/secret-to-growable-buffer` (CR024): 1 each.
  - `secret-lifecycle/taint-exposure` (CR014) on `secret_key.into()` in
    `src/aws.rs` and a `write!` display of a VRF secret key in `src/vrf/mod.rs`.
  - `secret-lifecycle/constant-time` (CR020) on UI key-code comparisons.
  - `secret-lifecycle/missing-zeroize` (CR013) on `GenerateRandomSeed`, KES/VRF
    secret types.
  - `secret-lifecycle/insecure-debug` (CR010) and `insecure-clone` (CR011) on
    secret types.
- `pqc/classical-algorithm` (CR017) warns about `Secp256k1` usage in
  `src/machine/error.rs` and `src/machine/runtime.rs`.
- `rng-misuse/missing-cryptorng-bound` (CR008) warns in simulator data
  generation helpers (`src/simulator/data_generation/*`).
- `crypto-catalog/primitive` (CR021) reports 11 info-level findings under the
  NIST default because `secp256k1` is catalogued as transitional.
- Under CNSA 2.0, the catalog-driven rule reports 291 deny-level findings
  because Ed25519, SHA-256, and secp256k1 are forbidden in that profile.
  Cardano consensus mandates Ed25519, so these would need to be documented or
  allowlisted rather than replaced.

### Recommended action

1. Review secret-lifecycle findings in `src/effects/random_effects.rs`,
   `src/kes/mod.rs`, and `src/vrf/mod.rs`; add `Zeroize`/`ZeroizeOnDrop` where
   secret bytes are held directly and avoid `Debug`/`Clone` on secret types.
2. Add `CryptoRng` bounds to simulator RNG helpers or document why
   non-cryptographic generators are acceptable there.
3. Document or allowlist Ed25519 usage as protocol-mandated when targeting
   CNSA 2.0.
4. Continue monitoring PQC roadmap for Cardano signature schemes.

## Cross-repo totals (v0.9.0)

| Repository | Deny | Warn | Info | Rules |
|------------|------|------|------|-------|
| nova-slim  | 41   | 8    | 0    | `rng-misuse/thread-rng` (CR007), `memory-hygiene/*`, `secret-lifecycle/taint-exposure` (CR014) |
| bls        | 32   | 1    | 0    | `rng-misuse/thread-rng` (CR007), `rng-misuse/missing-cryptorng-bound` (CR008) |
| amaru      | 0    | 45   | 11   | `secret-lifecycle/*`, `memory-hygiene/*`, `primitive-misuse/static-nonce` (CR030), `pqc/classical-algorithm` (CR017), `crypto-catalog/primitive` (CR021) |

Under `--recommendations cnsa-2.0`, `amaru` rises to **291 deny** findings because
Ed25519, SHA-256, and secp256k1 are forbidden in that profile.

## Tool improvement noted

`cargo-cryptolint` currently excludes files under `tests/` when `--include-tests`
is not set, but it still scans `#[test]` functions and `#[cfg(test)]` blocks
inside `src/lib.rs`. A future improvement is to optionally skip `#[cfg(test)]`
items or `#[test]`-annotated functions when test code is excluded.
