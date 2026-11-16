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
     = threat actor score: 4.5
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
