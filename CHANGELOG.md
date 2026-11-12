# Changelog

All notable changes to `cargo-cryptolint` are documented in this file.

## [0.10.0] – Unreleased

### Added

- **Supply-chain crypto audit** (`supply-chain/*`): scan `Cargo.lock` for
  vulnerable, deprecated, and unmaintained cryptographic dependencies
  (CR033–CR035).
- **Audit evidence package** (`--audit-package <dir>`): bundle findings,
  inventory, rule coverage, catalog, and summary into a Markdown report for
  auditors.
- **CI policy-as-code gates** (`[ci]` config section): fail builds on
  deny/warn/info thresholds, including *new* findings when a baseline is
  provided.
- **Expanded hardcoded-secret detection** (`secret-lifecycle/hardcoded-secret`):
  detect PEM private keys, JWTs, AWS/GitHub/Slack/Stripe tokens, hex private
  keys, and BIP-39 seed phrases, with optional entropy filtering.
- **Fuzzing / property-test awareness**: `proptest` tests for
  fingerprint/normalize behavior and a `cargo-fuzz` skeleton in `fuzz/`.
- **Constant-time / side-channel hardening**
  (`secret-lifecycle/constant-time`): now flags ordering comparisons,
  `assert_eq!` / `assert_ne!` macros, and `.min()` / `.max()` / `.clamp()` on
  secret material.
- **SBOM metadata rule** (`supply-chain/sbom-metadata`, CR036): warn when
  `Cargo.toml` lacks `license`/`license-file` or `repository`.
- **Artifact signing rule** (`artifact-security/unsigned-release`, CR037): flag
  GitHub release workflows that publish or upload artifacts without signing or
  checksum steps.
- **AI-assisted remediation hardening**: retry with exponential backoff on
  transport/5xx errors, and reject empty AI responses so the fallback provider
  can take over.

### Changed

- Added `package_root` to `FileContext` so rules can inspect repository files
  outside scanned `.rs` sources.
- Added `license` and `repository` metadata to test fixtures to keep existing
  test counts stable under the new SBOM rule.

## [0.9.0]

- Added ASD (`asd`) built-in recommendation authority.
- Completed dogfooding update and version/schema bump to 0.9.0.
- Removed BLS12-381 from the NIST default catalog.
