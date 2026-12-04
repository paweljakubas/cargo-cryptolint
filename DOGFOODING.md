# Dogfooding `cargo-cryptolint`

This document records scans of the author's own repositories to validate the
tool on real code.

All v0.16.0 scans below were run with `cargo run --quiet -- ...` from this
checkout; reports identified `version` and `schema_version` as `0.16.0`. The
globally installed `cargo-cryptolint` binary still reports `0.12.0`.

## cargo-cryptolint (this repo)

```console
cargo run --quiet -- --no-fail
```

### Findings summary (v0.16.0)

| Files scanned | Deny | Warn | Info | Notable rules |
|---------------|------|------|------|---------------|
| 75            | 0    | 0    | 0    | none — self scan is clean |

### Inventory summary (v0.16.0)

- 51 cryptographic primitives detected: `cipher` 5, `hash` 17, `rng` 7, `signature` 22
- Approval breakdown: 17 approved, 27 forbidden, 7 transitional
- PQC readiness score: 57% (29 quantum-safe, 22 quantum-vulnerable, 0 unknown)

### Observations

- Self-referential active findings were eliminated in v0.15/v0.16; the old
  suppression recommendation for `format!` calls in `src/rules/secret_taint.rs`
  no longer applies.
- The inventory still sees identifiers inside rule implementations and catalogs;
  RSA/secp256k1 entries are expected self-referential test data.
- v0.16.0 PQC readiness additions are validated downstream by
  `pqc/classical-algorithm` (CR017) findings and `ML-DSA`/`ML-KEM`/`SLH-DSA`
  inventory support.
- v0.15 textbook `primitive-misuse` rules are validated by the expanded test
  suite; `custom-rng` fires on trusted-setup code below.
- v0.14.0 purple-team features remain validated by the Part 7 tutorial and test
  suite: threat-actor profiles, attack trees/graphs, D3FEND mapping, red-team
  procedures and emulation plans, Linux detection-rule packs, purple-team
  playbooks, KEV/EPSS enrichment, adversarial harnesses, purple-team metrics,
  and executive risk narrative.
- v0.13.0 adversarial-assurance features remain validated by the Part 6
  tutorial: adversary metadata, Sigma export, blue-team report, maturity
  scorecard, fix verification, fuzz-harness generation, migration planner, and
  attestation report.
- v0.13.0 audit-package artifacts (`ir-summary.md`,
  `maturity-scorecard.md`) are produced for every package.
- v0.12.0 audit-hardening features (`--audit-notes`, `--pre-commit`,
  `--format compliance`, `--diff-packages`) are validated by the expanded test
  suite and tutorial.
- v0.12.0 `rng-misuse/nonce-reuse` (CR043) does not yet fire on this repo
  because the codebase does not contain the specific pattern it targets.

### Recommended action

1. Keep the zero-active-findings result as a CI regression baseline.
2. Treat inventory hits inside rule/catalog code as self-referential data, not
   vulnerabilities.
3. Document or allowlist protocol-mandated classical primitives in downstream
   repos rather than blindly replacing them.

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

### Findings summary (v0.16.0)

| Crate   | Files scanned | Deny | Warn | Info | Notable rules |
|---------|--------------|------|------|------|---------------|
| prover  | 19           | 41   | 465  | 0    | `pqc/classical-algorithm` (CR017, 457), `rng-misuse/thread-rng` (CR007, 41), `memory-hygiene/secret-to-growable-buffer` (CR024, 3), `memory-hygiene/static-secret` (CR022, 2), `secret-lifecycle/taint-exposure` (CR014, 2), `supply-chain/sbom-metadata` (CR036, 1) |
| cli     | 10           | 0    | 10   | 0    | `pqc/classical-algorithm` (CR017, 8), `supply-chain/sbom-metadata` (CR036, 2) |

### Observations

- All 41 deny findings are `rand::thread_rng()` calls in the `prover` crate.
- v0.16.0 CR017 warnings dominate: 457 in `prover` and 8 in `cli`; these are
  classical primitive references in protocol/crypto code and need a documented
  migration/allowlist decision rather than mechanical replacement.
- `secret-lifecycle/taint-exposure` (CR014) no longer fires in the default `cli`
  scan; it remains at two warnings in `prover`.
- `supply-chain/sbom-metadata` (CR036) warnings appear because the crates do
  not set `license` or `repository` in their `Cargo.toml` files.

### Recommended action

1. Replace `thread_rng()` with `rand::rngs::OsRng` in any code path that could
   be used for real key or nonce generation.
2. Add `license` and `repository` metadata to `prover/Cargo.toml` and
   `cli/Cargo.toml`.
3. Triage CR017 into protocol-mandated, fixture, and replaceable categories;
   allowlist only with `reason`, `expires`, and `ticket`.
4. For benchmark and test-only randomness, either keep `thread_rng()` with an
   allowlist entry or switch to `OsRng` for consistency.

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

### Findings summary (v0.16.0)

| Crate                        | Files scanned | Deny | Warn | Info | Notable rules |
|------------------------------|--------------|------|------|------|---------------|
| groth16-prover               | 26           | 1    | 5    | 0    | `pqc/classical-algorithm` (CR017, 4), `supply-chain/sbom-metadata` (CR036, 1), `rng-misuse/thread-rng` (CR007, 1) |
| clis/trusted-setup           | 21           | 31   | 65   | 0    | `pqc/classical-algorithm` (CR017, 52), `rng-misuse/thread-rng` (CR007, 31), `primitive-misuse/custom-rng` (10), `supply-chain/sbom-metadata` (CR036, 2), `rng-misuse/missing-cryptorng-bound` (CR008, 1) |
| clis/trusted-setup/macros    | 1            | 0    | 1    | 0    | `supply-chain/sbom-metadata` (CR036, 1) |

### Observations

- 32 `rng-misuse/thread-rng` (CR007) findings remain: 1 in
  `groth16-prover/src/bin/benchmark_large_circuit.rs` and 31 across
  `trusted-setup` ceremony/phase2 code.
- v0.16.0 CR017 adds 56 warnings (4 in `groth16-prover`, 52 in
  `trusted-setup`) for classical primitives; most need documentation because
  the ceremony protocol fixes the underlying primitives.
- v0.15 `primitive-misuse/custom-rng` (10) now fires in `trusted-setup`, mostly
  around generic RNG helpers.
- `rng-misuse/missing-cryptorng-bound` (CR008) remains at one warning.
- `supply-chain/sbom-metadata` (CR036) warnings appear on all three crates
  because they lack `license` and `repository` metadata.
- No weak-hash/cipher/RSA findings. `bls` uses modern pairing-friendly
  curves (BLS12-381) and SHA-256/BLAKE2b where appropriate.

### Recommended action

1. Audit `trusted-setup/src/backend.rs`: repeated `thread_rng()` calls should
   be centralized on `OsRng` where real secrets or ceremony randomness are
   involved.
2. Review the 10 `custom-rng` findings and the single CR008 finding; add
   `CryptoRng` bounds or document why non-cryptographic generators are safe.
3. Add `license` and `repository` metadata to all three `Cargo.toml` files.
4. Document or allowlist classical primitives flagged by CR017 where the
   protocol requires them.

## Cross-repo totals

| Repository      | Deny | Warn | Info | Version note |
|-----------------|------|------|------|--------------|
| cargo-cryptolint| 0    | 0    | 0    | v0.16.0; self scan clean |
| nova-slim       | 41   | 475  | 0    | v0.16.0; CR017 dominates warnings |
| bls             | 32   | 71   | 0    | v0.16.0; CR017 and `custom-rng` added |

## Tool notes

- v0.16.0 dogfooding used `cargo run` because the installed
  `cargo-cryptolint` binary is older (`0.12.0`).
- `cargo-cryptolint` currently excludes files under `tests/` when `--include-tests`
  is not set, but it still scans `#[test]` functions and `#[cfg(test)]` blocks
  inside `src/lib.rs`. A future improvement is to optionally skip `#[cfg(test)]`
  items or `#[test]`-annotated functions when test code is excluded.
