## Part 4: Customization

### Chapter 18: Custom rule packs

#### Rationale

Every organization has its own forbidden APIs, legacy libraries, or internal
patterns. Recompiling `cargo-cryptolint` for each new rule is impractical.
**Rule packs** are TOML files that add new rules without touching the tool’s
source code. They support regex matching on source text and AST-path matching
on crate and type names.

#### Example rule pack

The `examples/custom-rule-pack/` directory contains a tiny project and a custom
rule pack:

```toml
# examples/custom-rule-pack/pack.toml
name = "my-org-pack"
version = "0.1.0"

[[rules]]
id = "my-org/no-legacy-crypto"
severity = "warn"
message = "legacy_crypto is banned by our security team"
attack = "legacy_crypto has not been audited and may use weak primitives."
help = "Use sha2::Sha256 or an approved cryptographic library."
references = ["CWE-327"]

[rules.matches.regex]
pattern = "legacy_crypto::hash"
```

The source file contains the banned pattern:

```rust
pub fn checksum(data: &[u8]) -> Vec<u8> {
    legacy_crypto::hash(data)
}
```

#### Scan with the pack

```console
cargo-cryptolint --manifest-path examples/custom-rule-pack/Cargo.toml \
    --rules-pack examples/custom-rule-pack/pack.toml --no-fail
```

You will see:

```text
warning[my-org/no-legacy-crypto]: legacy_crypto is banned by our security team
```

Custom rules appear alongside built-in rules in JSON/SARIF output and in the
metadata block.

#### Key takeaway

Rule packs let you encode organization-specific policy without forking the
tool.

*Next: [Chapter 19: Custom recommendation catalogs](#chapter-19-custom-recommendation-catalogs).*

---

### Chapter 19: Custom recommendation catalogs

#### Rationale

Built-in authorities cover many compliance regimes, but your organization may
have its own transition plan. A **custom recommendation catalog** lets you mark
specific primitives as approved, transitional, or forbidden and supply a
replacement note.

#### Example catalog

Create `examples/custom-catalog/catalog.toml`:

```toml
authority = "my-org"

[[recommendations]]
family = "hash"
name = "SHA-256"
approval = "forbidden"
replacement = "SHA-3-256"
note = "My org requires SHA-3 for all new systems."

[[recommendations]]
family = "signature"
name = "Secp256k1"
approval = "forbidden"
replacement = "ML-DSA"
note = "Transition to PQC signatures."
```

#### Scan with the catalog

```console
cargo-cryptolint --manifest-path examples/tutorial/ch09-primitive-misuse/Cargo.toml \
    --recommendations-file examples/custom-catalog/catalog.toml --no-fail
```

The `crypto-catalog/primitive` rule now uses your custom authority. In the
`ch09-primitive-misuse` crate, `secp256k1` and `SHA-256` become deny-level
findings, with help text pointing to `ML-DSA` and `SHA-3-256`.

#### When to use a custom catalog

- You have an internal algorithm transition roadmap.
- You need stricter rules than the built-in authorities provide.
- You want to experiment with a new authority before proposing it upstream.

#### Key takeaway

Catalogs decouple cryptographic policy from the tool. Define your own approved
and forbidden lists and apply them with the same scanning engine.

*Next: [Chapter 20: Allowlists & suppressions](#chapter-20-allowlists--suppressions).*

---

### Chapter 20: Allowlists & suppressions

#### Rationale

No policy is perfect. A legacy API, a test fixture, or a protocol-mandated
primitive may need a documented exception. `cargo-cryptolint` provides two
mechanisms:

- **Allowlist** in `cargo-cryptolint.toml` — for long-term, tracked exceptions.
- **Inline suppression** in source — for local, justified exceptions.

Allowlist entries require a reason, a ticket, and an expiry so exceptions do not
live forever; inline suppressions require a local reason on the same line.

#### Allowlist

The `examples/ci-tutorial/cargo-cryptolint.toml` contains:

```toml
[[allowlist]]
rule = "weak-hash/md5"
path = "src/lib.rs"
reason = "Legacy compatibility; tracked for removal in Q2"
ticket = "SEC-123"
expires = "2027-06-30"
```

When you scan the crate, the MD5 finding is reported under `Allowed by policy`
instead of as an active finding:

```text
2 finding(s): 1 deny, 1 warn, 0 info; 1 allowed by policy
```

The allowed entry still appears in JSON/SARIF with `allow_reason`,
`allow_ticket`, and `allow_expires`, so auditors can see the justification.

#### Inline suppression

For a one-off line, add a comment:

```rust
pub fn zero_iv_fixture() -> [u8; 12] {
    [0u8; 12] // cryptolint:ignore rng-misuse/predictable-nonce -- test fixture uses a zero IV intentionally
}
```

Suppressed findings do not count toward CI gates and are tracked separately in
the report.

#### When to use which

| Mechanism | Use when |
|-----------|----------|
| Allowlist | The exception spans multiple files or is expected to last months. |
| Inline suppression | The exception is a single line with a local reason. |

#### Key takeaway

Long-lived exceptions need a reason, a ticket, and an expiry; inline
suppressions need a local reason. If you cannot justify it, fix it.

---

*End of Part 4. Next: [Part 5: Audit hardening](part5.md).*

---

