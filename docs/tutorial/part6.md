## Part 6: Adversarial Assurance & Audit Operations

The previous parts produced findings, evidence packages, and compliance reports.
This part shifts the perspective from the developer to the adversary, the blue
 team, and the long-term owner of the codebase. You will learn how to enrich
findings with threat-actor context, export detection rules, build blue-team
reports, measure security maturity, verify fixes, plan crypto migrations, and
produce attestation documents.

### Chapter 28: Adversary metadata on every finding

#### Rationale

A finding that only says "MD5 is weak" leaves a team guessing about impact.
Adding adversary context makes the report actionable for defenders and auditors:

- **Exploit scenario**: what an attacker actually gains.
- **MITRE ATT&CK techniques**: how the weakness maps to known adversary behavior.
- **CVSS v4.0 vector and score**: a standardized severity signal.
- **Blue-team recommendation**: what to detect or monitor.
- **SDLC recommendation**: how to prevent the issue in the future.

#### Demonstration

Run `cargo-cryptolint` on the Chapter 28 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch28-adversary-metadata/Cargo.toml --no-fail
```

The human report now contains additional context for the MD5 finding:

```text
error[weak-hash/md5]: MD5 is cryptographically broken
  --> src/lib.rs:8:5
   |
 8 |     let mut hasher = Md5::new();
   |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^
   |
   = attack: ...
   = help: ...
   = exploit scenario: An attacker who intercepts the digest can craft a collision to impersonate a signed message or tamper with integrity checks.
   = mitre: T1550, T1565
   = cvss: 7.5 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
   = blue-team: Alert on any build or runtime invocation of MD5; treat resulting artifacts as untrusted until re-signed with SHA-256 or better.
   = sdlc: Replace with SHA-256 or SHA-3 during design review; add a CI rule that denies new MD5/SHA1 imports.
```

The same fields are present in JSON output under `exploit_scenario`,
`mitre_techniques`, `cvss_score`, `cvss_vector`,
`blue_team_recommendation`, and `sdlc_recommendation`.

#### Key takeaway

Context turns a lint finding into a defensive signal. Every finding should
carry both adversary impact and actionable remediation guidance.

---

### Chapter 29: Sigma rule export

#### Rationale

Findings tell the development team what is wrong. Sigma rules tell the SOC what
to detect. Exporting findings as Sigma rules closes the loop between code-level
linting and operational monitoring.

#### Demonstration

Run the Sigma export against the Chapter 29 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch29-sigma-export/Cargo.toml \
  --format sigma --no-fail
```

The output is a YAML document with one Sigma rule per finding:

```yaml
---
title: cargo-cryptolint: MD5 is cryptographically broken
id: 2d4c9b4e-...
status: experimental
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        - 'Md5'
        - 'CR001'
        - 'lib'
    condition: selection
tags:
    - attack.t1550
    - attack.t1565
level: high
```

The rule title, detection keywords, MITRE tags, and level are derived from the
finding metadata. The `id` is a deterministic UUID generated from the finding
fingerprint, so the same code always produces the same rule identifier.

#### Key takeaway

Turn static findings into live detection rules. Feed the Sigma output into your
SIEM so the weaknesses found in code are also monitored in runtime logs.

---

### Chapter 30: Blue-team report

#### Rationale

Security operations teams need more than a list of code issues. They need to
know which MITRE techniques are in play, what log sources to monitor, and how
to tune detection rules so they are actionable and not noisy.

#### Demonstration

Run the blue-team report against the Chapter 30 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch30-blue-team-report/Cargo.toml \
  --format blue-team --no-fail
```

The report opens with a summary table:

```markdown
| MITRE Technique | Findings |
|---|---:|
| T1550 | 1 |
| T1565 | 1 |
```

Each technique section lists log sources, the affected findings, exploit
scenarios, blue-team actions, and tuning notes. For example:

```markdown
## T1550

**Detection focus:** Forged credentials, certificates, or signatures relying on weak hashes or RSA padding.

### Log sources

- CI build logs
- artifact signing logs
- package manager audit logs

### Findings

- `weak-hash/md5` (`CR001`) — MD5 is cryptographically broken at `src/lib.rs:8`
  - **Exploit scenario:** An attacker who intercepts the digest can craft a collision ...
  - **Blue-team action:** Alert on any build or runtime invocation of MD5 ...
  - **CVSS:** 7.5 CVSS:4.0/...
```

#### Key takeaway

Give your SOC a report written in their language. Map findings to MITRE,
log sources, and tuning guidance so detections can be deployed immediately.

---

### Chapter 31: Codebase maturity scorecard

#### Rationale

A clean scan today does not guarantee a secure project tomorrow. Mature projects
have documentation, tests, access controls, supply-chain gates, error handling,
crypto configuration, and CI policy enforcement.

#### Demonstration

Run the maturity scorecard against the Chapter 31 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch31-maturity-scorecard/Cargo.toml \
  --format maturity --no-fail
```

The output is a Markdown table:

```markdown
# Codebase Security Maturity Scorecard

**Overall maturity:** Satisfactory

| Criterion | Rating | Evidence | Recommendation |
|-----------|--------|----------|----------------|
| Documentation | Missing | — | Add a README.md and a docs/ directory ... |
| Testing & CI | Moderate | tests/ (1 tests) | Add unit/integration tests and run them in CI ... |
```

Ratings are Missing, Weak, Moderate, Satisfactory, or Strong. Evidence lists
files that were found, such as `README.md`, `tests/`, `Cargo.lock`,
`cargo-cryptolint.toml`, or CI workflow files.

#### Key takeaway

Measure the process around the code, not just the code itself. A maturity
scorecard gives leadership a repeatable way to track security posture.

---

### Chapter 32: Verify fixes against a baseline

#### Rationale

Security sprints often produce a list of findings to fix. A week later you need
to prove that the fixes actually landed. Comparing the current scan against a
baseline of fingerprints tells you what is fixed, what remains, and what is new.

#### Demonstration

First, capture a baseline from the Chapter 32 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch32-verify-fixes/Cargo.toml \
  --write-baseline /tmp/ch32-baseline.txt
```

The file contains the fingerprint of the MD5 finding. Now imagine the team
claims the issue is fixed. Run the verification:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch32-verify-fixes/Cargo.toml \
  --verify-fixes /tmp/ch32-baseline.txt
```

Because the MD5 call is still present, the report shows the fingerprint as
**remaining** and exits with code 1:

```markdown
# Fix Verification Report

| Status | Count |
|---|---:|
| fixed | 0 |
| remaining | 1 |
| new | 0 |

## Remaining baseline fingerprints

- `blake3:...` — `weak-hash/md5` at `src/lib.rs:8`

1 baseline fingerprint(s) remain active.
```

Use `--no-fail` to get the report without failing the CI job.

#### Key takeaway

Fixes need evidence. Store a fingerprint baseline at the start of a remediation
sprint and verify against it before the sprint is declared complete.

---

### Chapter 33: IR summary and maturity card in audit package

#### Rationale

When a security incident occurs, responders need a fast snapshot of the
project's cryptographic posture: what primitives are used, where key material
lives, which findings are active, and what the supply chain looks like. The
audit package now includes an incident-response summary and a maturity scorecard
alongside the existing findings and inventory.

#### Demonstration

Generate an audit package for the Chapter 33 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch33-ir-summary/Cargo.toml \
  --no-fail --audit-package /tmp/ch33-audit
```

Inspect the IR snapshot:

```console
cat /tmp/ch33-audit/ir-summary.md
```

The file contains:

- **Audit metadata** — tool version, schema, timestamp, git commit.
- **Crypto inventory summary** — primitives by family, approval status, PQC score.
- **Weak spots** — active findings with rule, severity, and location.
- **Key-material file locations** — paths to files that handle secrets or keys.
- **Supply-chain snapshot** — every package from `Cargo.lock`.
- **Response checklist** — triage steps for incident handlers.

Also inspect the maturity scorecard:

```console
cat /tmp/ch33-audit/maturity-scorecard.md
```

It reuses the same maturity renderer used by `--format maturity`.

#### Key takeaway

Ship an audit package that is useful during an incident, not just during a
compliance review. IR and maturity artifacts turn the package into a
ready-to-use response document.

---

### Chapter 34: Fuzz and proptest harness generation

#### Rationale

Cryptographic code benefits enormously from fuzzing and property-based testing,
but writing the first harness is tedious. `cargo-cryptolint` can scan the
project for functions named `encrypt*`, `decrypt*`, `sign*`, `verify*`, or
`parse*` and emit starter harnesses for `cargo-fuzz` and `proptest`.

#### Demonstration

Run the generator against the Chapter 34 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch34-fuzz-harnesses/Cargo.toml \
  --generate-fuzz-harnesses /tmp/ch34-harnesses
```

The tool prints the generated files:

```text
Generated fuzz/proptest harnesses:
  /tmp/ch34-harnesses/fuzz_target.rs
  /tmp/ch34-harnesses/proptest.rs
```

`fuzz_target.rs` contains a `cargo-fuzz` style stub with placeholders for each
discovered function. `proptest.rs` contains round-trip proptest stubs.

The generator never modifies your source files. Review the stubs, fill in the
real input types, and add them to your test suite.

#### Key takeaway

Lower the barrier to fuzzing. Auto-generate harnesses for crypto entry points
and expand them into a real fuzzing campaign.

---

### Chapter 35: Crypto-agility migration planner

#### Rationale

Quantum computing and evolving standards mean some algorithms need to be
replaced. A migration plan tells the team what to replace first, what to
replace it with, and in what order.

#### Demonstration

Run the migration planner against the Chapter 35 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch35-migration-planner/Cargo.toml \
  --format migration --no-fail
```

The output is a prioritized Markdown plan:

```markdown
# Crypto-Agility Migration Plan

Plan generated using the **nist-sp-800-131a** recommendation authority.

## Priority 1: Quantum-vulnerable signatures and key agreement

No quantum-vulnerable primitives identified.

## Priority 2: Deprecated hashes, ciphers, and modes

| Primitive | Family | Location | Recommended replacement |
|-----------|--------|----------|-------------------------|
| `MD5` | hash | `src/lib.rs:9` | `SHA-256` |
| `SHA-1` | hash | `src/lib.rs:13` | `SHA-256` |

## Priority 3: Other findings to address

- `weak-hash/md5` (1 occurrence(s))
- `weak-hash/sha1` (1 occurrence(s))
```

The plan also includes algorithm transition guidance (for example RSA to
ML-DSA, DH to ML-KEM) and a migration checklist.

#### Key takeaway

Treat crypto migration as a planned program, not a panic. Use the migration
plan to prioritize work by quantum risk and deprecation status.

---

### Chapter 36: Attestation report

#### Rationale

Regulators, customers, and internal governance often want a one-page attestation
that summarizes the cryptographic health of a project. `cargo-cryptolint` can
produce this directly from a scan.

#### Demonstration

Run the attestation report against the Chapter 36 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch36-attestation/Cargo.toml \
  --format attestation --no-fail
```

The output is a single Markdown page:

```markdown
# Cryptographic Attestation Summary

| Field | Value |
|---|---|
| Project | `cargo-cryptolint-tutorial-ch36` |
| Date | 2026-11-13 ... |
| Scanner version | 0.13.0 |
| Schema version | 0.13.0 |
| Findings | 1 active (1 deny, 0 warn, 0 info) |
| Maturity grade | Satisfactory |
| Compliance | fail |
```

The report also lists findings, explains the compliance determination, and
provides an authorized sign-off block.

#### Key takeaway

Generate attestations automatically from every scan. They give stakeholders a
concise, signable record of cryptographic posture.

---

Continue to [Part 7: Purple-Team Cryptography](part7.md).
