## Part 7: Purple-Team Cryptography

This part turns `cargo-cryptolint` into a purple-team assistant. You will model
threat actors, build attack trees and graphs, map offensive findings to
defensive controls, write red-team procedures and detection rules, enrich
findings with threat intelligence, generate adversarial test harnesses, and
produce metrics and narratives that executives can act on.

### Chapter 37: Threat-actor profiles

#### Rationale

Not every cryptographic weakness is equally interesting to every adversary.
A ransomware operator cares about impact techniques such as `T1486`, while an
APT cares about credential access and covert channels. Re-scoring findings by
the actor most likely to exploit them helps prioritize remediation.

#### Demonstration

Run the scan against the Chapter 37 crate with the `ransomware` profile:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch37-threat-actor-profiles/Cargo.toml \
  --threat-actor ransomware --no-fail
```

The MD5 finding now carries an extra block:

```text
     = mitre: T1550, T1565
     = threat actor profile: ransomware
     = threat actor score: 3.3
```

The score is derived from the profile's interest in the finding's MITRE
techniques and rule family, multiplied by a severity weight. The JSON report
includes `threat_actor_profile` and `threat_actor_score`.

You can also load custom profiles from a TOML file:

```toml
[profiles.ransomware]
techniques = ["T1486:1.5", "T1573.001:1.3"]
rules = ["weak-hash/md5:1.1"]
```

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch37-threat-actor-profiles/Cargo.toml \
  --threat-actor ransomware \
  --threat-actor-config /tmp/custom-profiles.toml \
  --no-fail
```

#### Key takeaway

Use threat-actor context to rank findings by the adversaries that matter most
to your organization, not just by generic severity.

---

### Chapter 38: Attack trees

#### Rationale

A flat list of findings makes it hard to see how weaknesses combine into a
compromise. An attack tree shows the path from high-level objective through
ATT&CK tactics down to individual code-level findings.

#### Demonstration

Generate a Mermaid attack tree from the Chapter 38 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch38-attack-trees/Cargo.toml \
  --format attack-tree --no-fail
```

The output is a Mermaid `graph TD` diagram:

```mermaid
graph TD
    root([Compromise system via cryptographic weakness])
    OR_Impact[[OR: Impact]]
    weak_hash_md5_blake3([weak-hash/md5 (blake3:...])
    root --> OR_Impact
    OR_Impact --> weak_hash_md5_blake3
```

Switch to Graphviz DOT syntax with `--tree-format dot`.

#### Key takeaway

Communicate risk visually. Attack trees help red-teamers and architects see
which findings enable which high-level objective.

---

### Chapter 39: Attack-graph chaining

#### Rationale

Real attacks are rarely one hop. Weak randomness can lead to a predictable
nonce, which can lead to a deterministic ECDSA signature, which can lead to
signature forgery. An attack graph makes these multi-step chains explicit.

#### Demonstration

Generate an attack graph from the Chapter 39 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch39-attack-graphs/Cargo.toml \
  --format attack-graph --no-fail
```

Because the crate uses MD5, the graph contains a chain from `weak-hash/md5` to
the synthetic objective `Objective: signature forgery`:

```mermaid
graph TD
    blake3_abc123["weak-hash/md5 (blake3:abc123...)"]
    objective_signature_forgery((Objective: signature forgery))
    blake3_abc123 --> objective_signature_forgery
```

Switch to DOT with `--graph-format dot`.

#### Key takeaway

Look beyond individual findings. Chains show how a low-severity weakness can
enable a high-impact outcome.

---

### Chapter 40: D3FEND countermeasures

#### Rationale

Offensive findings need defensive counterparts. D3FEND maps each weakness to a
concrete countermeasure such as message encryption, software updates, or manual
hunting.

#### Demonstration

Render the D3FEND matrix for the Chapter 40 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch40-d3fend/Cargo.toml \
  --format d3fend --no-fail
```

The output is a Markdown table:

```markdown
| Finding | Rule | MITRE ATT&CK | D3FEND |
|---|---|---|---|
| `src/lib.rs:2` | `weak-hash/md5` | T1550, T1565 | D3-SU, D3-MAN |
```

The human report also lists `= d3fend:` for each finding, and the JSON report
includes `d3fend_techniques`.

#### Key takeaway

Pair every offensive technique with a defensive control. D3FEND gives blue-team
readers a ready-to-use mapping.

---

### Chapter 41: Red-team procedures and emulation plans

#### Rationale

Security teams run adversary emulation exercises to validate controls. A finding
that includes a concrete red-team procedure can be dropped straight into an
emulation plan with MITRE TTPs and expected artifacts.

#### Demonstration

Run the emulation plan export against the Chapter 41 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch41-emulation-plans/Cargo.toml \
  --format emulation-plan --no-fail
```

The output is a YAML document:

```yaml
adversary_emulation_plan:
  objective: |
    Demonstrate and validate exploitation paths for the cryptographic
    weaknesses identified by cargo-cryptolint.
  finding_count: 1
  ttps:
    - id: TTP-000
      rule: weak-hash/md5
      mitre_techniques:
        - T1550
        - T1565
      procedure: |
        Craft an MD5 collision with a tool such as hashclash, produce two
        documents with the same digest, and replace the legitimate signed
        document with the malicious one.
      expected_artifacts:
        - process creation logs containing the target binary
        - CI/build logs showing use of the weak primitive
```

The human report also prints `= red-team procedure:` for each finding.

#### Key takeaway

Turn static findings into executable red-team procedures. Emulation plans make
it easy to validate whether your detections actually fire.

---

### Chapter 42: Linux detection rule packs

#### Rationale

Code-level findings are useful to developers, but blue teams need detection
rules they can deploy on endpoints and networks. A single command can generate a
starter rule pack covering multiple log sources.

#### Demonstration

Generate the detection-rule pack from the Chapter 42 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch42-detection-rules/Cargo.toml \
  --format detection-rules --no-fail
```

The tool creates a `cargo-cryptolint-detection-rules/` directory with:

- `sigma/rules.yml` — Sigma rules derived from findings.
- `suricata/rules.rules` — Suricata network-detection stubs.
- `yara/rules.yar` — YARA rules for binaries using weak crypto imports.
- `osquery/queries.sql` — OSQuery queries for crypto library loads.
- `auditd/rules.rules` — auditd rules for crypto-tool invocations.
- `ebpf/trace.c` — eBPF tracepoint stub for `crypto_*` calls.

The rules are templates based on static findings; review and tune them before
production deployment.

#### Key takeaway

Bridge code findings and operational detection. Generate a starter rule pack and
customize it for your SIEM, EDR, and network sensors.

---

### Chapter 43: Purple-team playbooks

#### Rationale

Purple-team exercises need a shared script: red does something, blue detects it,
and both validate the outcome. A playbook format keeps the exercise structured
and repeatable.

#### Demonstration

Generate a purple-team playbook for the Chapter 43 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch43-purple-team-playbooks/Cargo.toml \
  --format purple-team --no-fail
```

Each finding becomes a play with four sections:

- **Red step** — the concrete offensive procedure.
- **Blue step** — the detection or monitoring action.
- **Expected telemetry** — the log source and event pattern to watch for.
- **Validation** — how to confirm the detection fires.

For example, the MD5 play tells red to craft a collision and tells blue to
alert on MD5 usage in build logs.

#### Key takeaway

Turn every finding into a purple-team exercise. The playbook format ensures red
and blue share the same objective and success criteria.

---

### Chapter 44: Threat-intel enrichment (KEV / EPSS)

#### Rationale

A supply-chain finding becomes more actionable when you know it is in CISA's
Known Exploited Vulnerabilities catalog and has an EPSS probability score.
Threat-intel enrichment links code-level findings to real-world exploitability.

#### Demonstration

The Chapter 44 crate depends on an older `rsa` crate. Scan it with threat-intel
enrichment enabled:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch44-threat-intel/Cargo.toml \
  --threat-intel-cache /tmp/cryptolint-kev.json \
  --refresh-threat-intel \
  --no-fail
```

For the `supply-chain/vulnerable-crypto-crate` finding you will see `kev` and
`epss` fields. With `--refresh-threat-intel` the values come from the live feed
and vary by run; offline, the tool falls back to an embedded catalog such as:

```text
     = kev: CVE-2023-49092
     = epss: 0.0012
```

The JSON report includes `kev_cves` and `epss_score`.

#### Key takeaway

Prioritize remediation by real-world exploitability. KEV and EPSS turn a static
dependency warning into a threat-informed decision.

---

### Chapter 45: Dynamic adversarial harnesses

#### Rationale

Static analysis finds design flaws, but dynamic testing finds runtime behavior.
Adversarial harnesses give red teams and researchers fuzz targets, property
tests, fault-injection tests, constant-time measurements, and randomness checks.

#### Demonstration

The Chapter 45 crate exposes `encrypt` and `decrypt` functions. Generate a full
adversarial harness set:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch45-adversarial-harnesses/Cargo.toml \
  --generate-adversarial-harnesses /tmp/ch45-harnesses \
  --run-adversarial-tests
```

The tool writes:

- `/tmp/ch45-harnesses/fuzz_target.rs`
- `/tmp/ch45-harnesses/proptest.rs`
- `/tmp/ch45-harnesses/randomness_check.sh`
- `/tmp/ch45-harnesses/fault_injection.rs`
- `/tmp/ch45-harnesses/constant_time.rs`

It then attempts the checks whose tools are present. `cargo test` runs from the
current directory, so run this command from a Cargo project root. If `ent` is
not installed, the randomness check prints `skipped: ent not found` instead of
failing.

#### Key takeaway

Combine static and dynamic testing. Generated harnesses are stubs that should be
reviewed, linked to real input types, and expanded into a full adversarial
campaign.

---

### Chapter 46: Continuous purple-team metrics

#### Rationale

Executives and security-engineering leaders need trendable numbers: attack paths,
detection coverage, mean severity, and known-exploited vulnerability count.
Continuous metrics make it possible to track improvement over time.

#### Demonstration

Emit purple-team metrics for the Chapter 46 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch46-purple-metrics/Cargo.toml \
  --format purple-metrics --no-fail
```

The output is a JSON object:

```json
{
  "attack_paths": 1,
  "mapped_techniques": 2,
  "techniques_with_detection_rules": 2,
  "detection_coverage_percent": 100.0,
  "mean_cvss": 7.5,
  "mean_threat_actor_score": 0.0,
  "kev_count": 0
}
```

Store the output in CI and diff it across releases to measure progress.

#### Key takeaway

Measure what matters. Purple-team metrics connect code findings to higher-level
risk and coverage indicators.

---

### Chapter 47: Executive risk narrative

#### Rationale

Attestations and audit summaries are read by non-technical decision makers. An
executive narrative translates the technical findings into highest-impact
attack chains, likely threat actors, and control gaps.

#### Demonstration

Generate an attestation for the Chapter 47 crate:

```console
cargo run --bin cargo-cryptolint -- \
  --manifest-path examples/tutorial/ch47-risk-narrative/Cargo.toml \
  --format attestation --no-fail
```

The report now includes a **Purple-team risk narrative** section:

```markdown
## Purple-team risk narrative

### Highest-impact attack chain
The longest observed chain is: **weak-hash/md5 -> Objective: signature forgery**.

### Most likely threat actor
The findings are most consistent with the **ransomware** profile.

### Top control gaps
All mapped ATT&CK techniques have detection coverage.

**Coverage summary:** 2 mapped techniques, 2 with detection rules (100.0%).
**Known exploited CVEs observed:** 0.
```

The same narrative appears in `--audit-package summary.md`.

#### Key takeaway

Give leadership a story, not just a score. The purple-team narrative connects
findings to adversaries, chains, and controls.

---
