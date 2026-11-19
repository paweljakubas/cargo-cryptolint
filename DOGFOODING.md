# Dogfooding `cargo-cryptolint`

This document records scans of the author's own repositories to validate the
tool on real code.

## cargo-cryptolint (this repo)

```console
cargo run --quiet -- --no-fail
```

### Findings summary (v0.14.0)

| Files scanned | Deny | Warn | Info | Notable rules |
|---------------|------|------|------|---------------|
| 75            | 16   | 46   | 6    | `auto-comm/plain-can-frame` (CR061), `secret-lifecycle/taint-exposure` (CR014), `primitive-misuse/rsa-pkcs1v15` (CR028), `memory-hygiene/static-secret` (CR022), `secret-lifecycle/missing-zeroize` (CR013), `crypto-catalog/primitive` (CR021), `primitive-misuse/static-nonce` (CR030), `memory-hygiene/secret-to-growable-buffer` (CR024) |

### Inventory summary (v0.14.0)

- 35 cryptographic primitives detected
- PQC readiness score: 83% (29 quantum-safe, 6 quantum-vulnerable)

### Observations

- The 12 `primitive-misuse/rsa-pkcs1v15` findings come from documentation/tests
  that mention RSA PKCS#1 v1.5 as a deprecated pattern.
- `secret-lifecycle/taint-exposure` (CR014) fires on `format!` calls used to
  build diagnostic messages inside the taint-analysis rule itself; these are
  known false-positive patterns in rule code.
- Memory-hygiene and missing-zeroize findings are expected on secret-like types
  used in the test fixtures.
- The 16 deny findings are domain rules matching rule implementations and
  tutorial examples in this repository; they are expected in dogfooding.
- New v0.14.0 purple-team features are validated by the expanded test suite and
  Part 7 tutorial: threat-actor profiles, attack trees/graphs, D3FEND mapping,
  red-team procedures and emulation plans, Linux detection-rule packs,
  purple-team playbooks, KEV/EPSS enrichment, adversarial harnesses, purple-team
  metrics, and executive risk narrative.
- New v0.13.0 adversarial-assurance features are validated by the Part 6
  tutorial: adversary metadata, Sigma export, blue-team report, maturity
  scorecard, fix verification, fuzz-harness generation, migration planner, and
  attestation report.
- New v0.13.0 audit-package artifacts (`ir-summary.md`,
  `maturity-scorecard.md`) are produced for every package.
- New v0.12.0 audit-hardening features (`--audit-notes`, `--pre-commit`,
  `--format compliance`, `--diff-packages`) are validated by the expanded test
  suite and tutorial.
- New v0.12.0 `rng-misuse/nonce-reuse` (CR043) does not yet fire on this repo
  because the codebase does not contain the specific pattern it targets.

### Recommended action

1. Add suppression annotations to the self-referential `format!` calls in
   `src/rules/secret_taint.rs` with a justification.
2. Continue treating fixture-related findings as test data rather than real
   vulnerabilities.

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

### Findings summary (v0.14.0)

| Crate   | Files scanned | Deny | Warn | Info | Notable rules |
|---------|--------------|------|------|------|---------------|
| prover  | 19           | 41   | 8    | 0    | `rng-misuse/thread-rng` (CR007), `memory-hygiene/secret-to-growable-buffer` (CR024), `memory-hygiene/static-secret` (CR022), `secret-lifecycle/taint-exposure` (CR014), `supply-chain/sbom-metadata` (CR036) |
| cli     | 10           | 0    | 3    | 0    | `supply-chain/sbom-metadata` (CR036), `secret-lifecycle/taint-exposure` (CR014) |

### Observations

- All 41 deny findings are `rand::thread_rng()` calls in the `prover` crate.
- `supply-chain/sbom-metadata` (CR036) warnings appear because the `prover` and
  `cli` crates do not set `license` or `repository` in their `Cargo.toml` files.
- Memory-hygiene and taint-exposure findings are unchanged from v0.10.0.

### Recommended action

1. Replace `thread_rng()` with `rand::rngs::OsRng` in any code path that could
   be used for real key or nonce generation.
2. Add `license` and `repository` metadata to `prover/Cargo.toml` and
   `cli/Cargo.toml`.
3. For benchmark and test-only randomness, either keep `thread_rng()` and add
   an allowlist entry with `reason`, `expires`, and `ticket`, or switch to
   `OsRng` anyway for consistency.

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

### Findings summary (v0.14.0)

| Crate                        | Files scanned | Deny | Warn | Info | Notable rules |
|------------------------------|--------------|------|------|------|---------------|
| groth16-prover               | 26           | 1    | 1    | 0    | `rng-misuse/thread-rng` (CR007), `supply-chain/sbom-metadata` (CR036) |
| clis/trusted-setup           | 21           | 31   | 3    | 0    | `rng-misuse/thread-rng` (CR007), `rng-misuse/missing-cryptorng-bound` (CR008), `supply-chain/sbom-metadata` (CR036) |
| clis/trusted-setup/macros    | 1            | 0    | 1    | 0    | `supply-chain/sbom-metadata` (CR036) |

### Observations

- 32 `rng-misuse/thread-rng` (CR007) findings are `rand::thread_rng()` calls.
- `groth16-prover`: a single call in `src/bin/benchmark_large_circuit.rs`.
- `trusted-setup`: 31 calls spread across ceremony/phase2 code, especially
  `src/backend.rs`, `src/ceremony.rs`, `src/phase2.rs`, `src/prover.rs`, and
  the CLI drivers.
- `trusted-setup` also has one `rng-misuse/missing-cryptorng-bound` (CR008)
  warning: a generic RNG parameter that is not bounded by `CryptoRng`.
- `supply-chain/sbom-metadata` (CR036) warnings appear on all three crates
  because they lack `license` and `repository` metadata.
- No weak-hash/cipher/RSA/curve findings. `bls` uses modern pairing-friendly
  curves (BLS12-381) and SHA-256/BLAKE2b where appropriate.

### Recommended action

1. Audit `trusted-setup/src/backend.rs`: 11 `thread_rng()` calls in a single
   file suggests a common helper or repeated pattern that should be centralized
   on `OsRng`.
2. Add `license` and `repository` metadata to all three `Cargo.toml` files.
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

### Findings summary (v0.14.0)

| Authority                  | Files scanned | Deny | Warn | Info | Notable rules |
|----------------------------|---------------|------|------|------|---------------|
| nist-sp-800-131a (default) | 820           | 1    | 47   | 11   | `supply-chain/vulnerable-crypto-crate` (CR033), `secret-lifecycle/*`, `memory-hygiene/*`, `primitive-misuse/static-nonce` (CR030), `pqc/classical-algorithm` (CR017), `crypto-catalog/primitive` (CR021) |
| cnsa-2.0                   | 820           | 292  | 47   | 1    | `crypto-catalog/primitive` (CR021) flags Ed25519/SHA-256 as forbidden, plus the rules above |

### Inventory summary (v0.14.0)

- 460 cryptographic primitives detected:
  - `cipher`: 204 (AES-CBC/CTR/ECB references in Plutus crypto builtins)
  - `hash`: 54 (BLAKE2b, SHA-256)
  - `signature`: 202 (BLS12-381, Ed25519, secp256k1)
- Approval breakdown under NIST default: 247 approved, 9 transitional, 204 forbidden
- PQC readiness score: 56% (258 quantum-safe hashes/ciphers, 202 quantum-vulnerable signatures)

### Observations

- `supply-chain/vulnerable-crypto-crate` (CR033) reports a deny-level finding
  for `rustls 0.21.12` (RUSTSEC-2024-0399).
- The 47 warnings include:
  - `primitive-misuse/static-nonce` (CR030): 7 static nonce/IV constants in
    Plutus builtin and VRF code.
  - `memory-hygiene/static-secret` (CR022): 5 static/const secret-like values.
  - `secret-lifecycle/constant-time` (CR020): 7 UI key-code comparisons.
  - `secret-lifecycle/missing-zeroize` (CR013) on `GenerateRandomSeed`, KES/VRF
    secret types.
  - `secret-lifecycle/insecure-debug` (CR010): 2 secret types with derived `Debug`.
  - `rng-misuse/missing-cryptorng-bound` (CR008) in simulator data generation
    helpers.
- `pqc/classical-algorithm` (CR017) warns about `Secp256k1` usage in
  `src/machine/error.rs` and `src/machine/runtime.rs`.
- `crypto-catalog/primitive` (CR021) reports info-level findings under the
  NIST default because `secp256k1` is catalogued as transitional.
- Under CNSA 2.0, the catalog-driven rule reports 292 deny-level findings
  because Ed25519, SHA-256, and secp256k1 are forbidden in that profile.
  Cardano consensus mandates Ed25519, so these would need to be documented or
  allowlisted rather than replaced.

### Recommended action

1. Review the `rustls` RUSTSEC advisory and upgrade to a fixed version.
2. Review secret-lifecycle findings in `src/effects/random_effects.rs`,
   `src/kes/mod.rs`, and `src/vrf/mod.rs`; add `Zeroize`/`ZeroizeOnDrop` where
   secret bytes are held directly and avoid `Debug`/`Clone` on secret types.
3. Add `CryptoRng` bounds to simulator RNG helpers or document why
   non-cryptographic generators are acceptable there.
4. Document or allowlist Ed25519 usage as protocol-mandated when targeting
   CNSA 2.0.
5. Continue monitoring PQC roadmap for Cardano signature schemes.

## Cross-repo totals (v0.14.0)

| Repository      | Deny | Warn | Info | Key v0.14.0 additions |
|-----------------|------|------|------|-----------------------|
| cargo-cryptolint| 16   | 46   | 6    | Purple-team feature test coverage; threat-actor profiles, attack trees/graphs, D3FEND mapping, red-team procedures, detection-rule packs, purple-team playbooks, KEV/EPSS enrichment, adversarial harnesses, purple-team metrics, and executive risk narrative |
| nova-slim       | 41   | 11   | 0    | No change from v0.13.0 |
| bls             | 32   | 5    | 0    | No change from v0.13.0 |
| amaru           | 1    | 47   | 11   | No change from v0.13.0 |

Under `--recommendations cnsa-2.0`, `amaru` rises to **292 deny** findings because
Ed25519, SHA-256, and secp256k1 are forbidden in that profile.

## Tool improvement noted

`cargo-cryptolint` currently excludes files under `tests/` when `--include-tests`
is not set, but it still scans `#[test]` functions and `#[cfg(test)]` blocks
inside `src/lib.rs`. A future improvement is to optionally skip `#[cfg(test)]`
items or `#[test]`-annotated functions when test code is excluded.
