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
