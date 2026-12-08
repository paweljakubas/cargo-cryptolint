# Changelog

All notable changes to `cargo-cryptolint` are documented in this file.

## [0.17.0] – Unreleased

### Added

- `pqc/broken-algorithm` (CR044, deny) flags broken or discarded PQC candidates:
  SIKE/SIDH, Rainbow, and GeMSS.
- `pqc/stateful-hash-signature` (CR045, warn) flags XMSS/LMS/HSS usage that
  needs explicit state-management review.
- PQC inventory coverage for NTRU Prime, FrodoKEM, SIKE/SIDH, Rainbow, GeMSS,
  and Picnic, plus the `Niederreiter` alias for Classic McEliece.
- PQC recommendations for NTRU Prime, FrodoKEM, Picnic, SIKE, Rainbow, and
  GeMSS.

### Changed

- Corrected PQC guidance for HQC, Classic McEliece, BIKE, and NTRU status.
- PQC readiness messages now identify RSA padding dependencies and avoid
  duplicate names.
- JSON report `schema_version` is now `0.17.0`.

## [0.16.0] – 2026-12-04

### Added

- Advisory-aligned PQC scan guidance in `README.md` using
  `--policy cnsa-2.0 --recommendations cnsa-2.0`.
- `SLH-DSA` to the crypto inventory and CNSA 2.0 recommendations catalog.
- `pqc-readiness` detection for BLS12-381, BN254, KZG, Groth16, and
  pairing-based code.

### Changed

- PQC inventory now reports ML-DSA, ML-KEM, and SLH-DSA as quantum-safe.

## [0.14.0]

### Added

- **Purple-team cryptography**:
  - Threat-actor profiles (`--threat-actor`, `--threat-actor-config`) with
    built-in `ransomware`, `apt`, `insider`, and `supply-chain` profiles and
    custom TOML overrides.
  - `--format attack-tree` and `--tree-format {mermaid|dot}` generate AND/OR
    attack trees grouped by ATT&CK tactic.
  - `--format attack-graph` and `--graph-format {mermaid|dot}` model multi-step
    attack chains across findings.
  - D3FEND countermeasure mapping (`d3fend_techniques`) and
    `--format d3fend` matrix.
  - Red-team procedures on every finding and `--format emulation-plan` YAML
    export in CTID/Atomic style.
  - `--format detection-rules` emits a Linux detection-rule pack with Sigma,
    Suricata, YARA, OSQuery, auditd, and eBPF templates.
  - `--format purple-team` generates per-finding purple-team playbooks.
  - KEV and EPSS threat-intel enrichment (`--threat-intel-cache`,
    `--refresh-threat-intel`) with offline fallback catalog.
  - `--generate-adversarial-harnesses` and `--run-adversarial-tests` write and
    optionally run fuzz, proptest, fault-injection, constant-time, and
    randomness harnesses.
  - `--format purple-metrics` emits continuous purple-team metrics JSON.
  - Executive purple-team risk narrative in `--format attestation` and audit
    package `summary.md`.
  - Part 7 of the tutorial: “Purple-Team Cryptography” (Chapters 37–47).

## [0.13.0]

### Added

- **Adversarial assurance & audit operations**:
  - Adversary metadata on every finding: exploit scenario, MITRE ATT&CK
    techniques, CVSS v4.0 score/vector, blue-team recommendation, and SDLC
    recommendation.
  - `--format sigma` exports Sigma rules for SIEM detection derived from
    findings.
  - `--format blue-team` renders a Markdown report grouping findings by MITRE
    technique with detection recommendations and tuning notes.
  - `--format maturity` renders a codebase security maturity scorecard.
  - `--verify-fixes <BASELINE>` compares active fingerprints to a baseline and
    reports fixed/remaining/new findings.
  - Audit packages now include `ir-summary.md` (incident-response snapshot) and
    `maturity-scorecard.md`.
  - `--generate-fuzz-harnesses <DIR>` writes `cargo-fuzz` and `proptest` stubs
    for functions named `encrypt*`, `decrypt*`, `sign*`, `verify*`, and `parse*`.
  - `--format migration` produces a prioritized crypto-agility migration plan.
  - `--format attestation` produces a one-page Markdown attestation summary.
- **Tutorial expansion**: Part 6 “Adversarial assurance & audit operations”
  (chapters 28–36) with hands-on demonstrations for every new feature.

## [0.12.0]

### Added

- **Audit hardening**:
  - `metadata.json` in every audit package: tool version, schema version,
    command line, git commit, rustc version, and CI run URL.
  - `--diff-packages <old> <new>` to compare two audit packages and report
    resolved, introduced, and unchanged findings.
  - `--format compliance` emits a standards compliance matrix (pass/fail per
    standard with mapped findings).
  - `dependencies.json` in every audit package: captured `Cargo.lock` package
    list for supply-chain reconstruction.
  - `--audit-notes <json>` attaches auditor triage notes to findings by
    fingerprint.
  - `--pre-commit` scans only git-staged Rust files for fast local gating.
- **Advanced cryptographic auditing**:
  - `rng-misuse/nonce-reuse` (CR043): detect the same `nonce`/`iv` variable
    passed to multiple encryption calls within one function.
- **Tutorial expansion**: Part 5 “Audit hardening” (chapters 21–27) with
  hands-on demonstrations for every new feature.

## [0.11.0]

### Added

- **Secret lifecycle hardening**:
  - `secret-lifecycle/insecure-copy` (CR038): flag secret-like types that derive
    `Copy`.
  - `secret-lifecycle/insecure-serialize` (CR039): flag secret-like types that
    derive `Serialize`.
- **Memory hygiene expansion**:
  - `memory-hygiene/secret-clear-fallacy` (CR040): flag `clear()`,
    `shrink_to_fit()`, `truncate()`, and `resize(0, …)` on secret containers.
  - `memory-hygiene/secret-leaked` (CR041): flag `Box::leak` and `Box::into_raw`
    on secret values.
  - `memory-hygiene/unsafe-secret-boundary` (CR042): flag unsafe blocks that
    reference secret-like variables.
- **Step-by-step tutorial** (`docs/TUTORIAL.md`) with a companion example crate
  in `examples/tutorial/` covering first scans, secret lifecycle, memory
  hygiene, randomness, primitive misuse, policies, supply chain, CI gating,
  audit packages, AI remediation, and suppressions.

## [0.10.0]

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
