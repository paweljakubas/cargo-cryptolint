# cargo-cryptolint

Source-level cryptographic policy enforcement for Rust.

Most Rust projects already run `cargo-audit` for known vulnerabilities and
`clippy` for general linting, but neither understands *cryptographic* policy.
`cargo-cryptolint` fills that gap: it scans your source with `syn`, flags weak
or misused cryptography, maps findings to standards and CWEs, and can fail CI
when new violations appear.

---

## Why this matters

Cryptographic mistakes are expensive and easy to introduce:

- A deprecated hash (`md5`, `sha1`) silently passes review because the code
  compiles.
- A secret key derives `Debug` and ends up in a log line.
- `thread_rng()` is used for a long-lived key, even though it is not fork-safe.
- `Cargo.lock` contains a vulnerable `rustls` or `openssl` version.

`cargo-cryptolint` catches these at pull-request time, before they reach
production.

---

## Features

| Feature | What it does |
|---------|--------------|
| **Source scanning** | Parses Rust source with `syn`; workspace and package aware. |
| **Weak primitives** | Flags MD5, SHA-1, DES, RC4, RSA < 2048, deprecated curves. |
| **Secret lifecycle** | Warns when secret types derive `Debug`, `Display`, `Clone`, `Copy`, `Serialize`, or miss `Zeroize`. |
| **Memory hygiene** | Detects static secrets, `clear()` fallacies, `Box::leak`, unsafe secret boundaries, raw pointers. |
| **Randomness & nonces** | Catches `thread_rng()` for crypto keys, predictable nonces, missing `CryptoRng` bounds. |
| **Primitive misuse** | Flags AES-ECB, AES-CBC, RSA-PKCS1v15, small RSA exponents, custom/non-approved RNGs, non-approved EC curves, static nonces, deterministic ECDSA. |
| **Taint & constant-time** | Tracks secret-typed values to logs/network and flags secret-dependent branches. |
| **Supply-chain** | Scans `Cargo.lock` for vulnerable, deprecated, and unmaintained crypto crates; checks SBOM metadata. |
| **Crypto catalog** | Built-in authorities: NIST SP 800-131A/SP 800-57, CNSA 2.0, BSI, ANSSI, PCI-DSS, Mozilla-Modern, ASD, SOGIS, ENISA; domain policy profiles for aerospace/SDLS, automotive, and military. |
| **Domain rules** | SDLS-aware aerospace rules, ISO/SAE 21434 automotive rules for ECU updates, CAN traffic, and ECU keys, and CNSA/NIST military rules for field loads, measured boot, and key escrow. |
| **PQC readiness** | Flags classical algorithms, broken/discarded PQC candidates (SIKE/SIDH, Rainbow, GeMSS), and stateful hash-signature state hazards. |
| **Inventory** | Enumerates hashes, ciphers, signatures, KDFs, RNGs with a PQC readiness score, including ML-KEM, ML-DSA, SLH-DSA, and candidate PQC families. |
| **Audit evidence** | `--audit-package` bundles findings, inventory, rule coverage, and summary for reviewers. |
| **CI gating** | `[ci]` thresholds, baseline/diff mode, GitHub Actions annotations, SARIF upload. |
| **Custom rules** | `--rules-pack` TOML files for organization-specific rules without recompiling. |
| **AI remediation** | Optional `--ai-fix` / `--ai-explain` via local Ollama or OpenAI-compatible endpoints. |

Full details, examples, and rationale are in the
[step-by-step tutorial](docs/TUTORIAL.md).

---

## Quick start

Install from source (Rust 1.100.0 or newer):

```console
cargo install --path .
cargo-cryptolint --init
```

Run your first scan:

```console
cd /path/to/your/rust-project
cargo-cryptolint --no-fail
```

Without `--no-fail`, `cargo-cryptolint` exits non-zero when deny-level findings
are present, which is what you want in CI.

Example output:

```text
error[weak-hash/md5]: MD5 is cryptographically broken and must not be used
  --> src/main.rs:4:5
   |
 4 |     md5::compute(data);
   |     ^^^^^^^^^^^^
   |
   = attack: MD5 collisions can be produced cheaply; an attacker can forge ...
   = help: Use SHA-256 or BLAKE3 instead.
   = refs: CWE-327, NIST-SP-800-131A
   = short id: CR001
   = fingerprint: blake3:...

1 finding(s): 1 deny, 0 warn, 0 info
```

---

## Common local usage

```console
# JSON report
cargo-cryptolint --format json --no-fail > report.json

# SARIF for GitHub Advanced Security
cargo-cryptolint --format sarif > findings.sarif

# Use a policy profile (nist-sp-800-131a, nist-sp-800-57, bsi, cnsa-2.0, pqc-ready, ethereum-pqc, fips-140-3, aerospace, automotive, military, ...)
cargo-cryptolint --policy nist-sp-800-57 --no-fail

# Inventory of cryptographic primitives
cargo-cryptolint --inventory --no-fail

# Audit evidence package for reviewers
cargo-cryptolint --audit-package ./audit-evidence

# Preview mechanical fixes
cargo-cryptolint --dry-run-fix
```

See `cargo-cryptolint --help` for all flags.

---

### Advisory-aligned PQC scan

The [NSA/CISA/ONCD Dec 2026 advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
calls for an immediate transition to post-quantum cryptography and flags 256-bit
ECC/pairings. For advisory-aligned Rust scans, use **both** flags:

```console
cargo-cryptolint --policy cnsa-2.0 --recommendations cnsa-2.0 --no-fail
```

`--policy cnsa-2.0` enforces CNSA 2.0 rule severities: Ed25519, X25519, BLS12-381
and secp256k1 are forbidden; P-384 is transitional; RSA requires at least 3072 bits.
`--recommendations cnsa-2.0` switches the primitive catalog so inventory and migration
reports use the same target: ML-DSA and ML-KEM. RSA-3072/P-384 are interim stopgaps,
not the target state.

`--policy pqc-ready` alone is discovery-only: it warns on classical algorithms but keeps
the default NIST SP 800-131A catalog, where Ed25519/X25519 are still “Approved”. Drop
`--no-fail` in CI once the baseline is set.

PQC readiness also flags broken or discarded algorithms with
`pqc/broken-algorithm` (CR044) and warns about stateful hash-signature state hazards
with `pqc/stateful-hash-signature` (CR045). The inventory recognizes standardized and
candidate PQC families, including ML-KEM, ML-DSA, SLH-DSA, Falcon, SPHINCS+, HQC,
Classic McEliece, BIKE, NTRU, NTRU Prime, and FrodoKEM, while marking SIKE, Rainbow,
and GeMSS as vulnerable in the inventory and forbidden in recommendations.

---

## CI integration

Add a `cargo-cryptolint.toml` to your project root:

```toml
[ci]
deny = 0
warn = 10
```

Then run in CI:

```console
cargo-cryptolint
```

The command exits non-zero when a gate is breached. `deny`/`warn`/`info` count
all active findings. With a baseline, `new_deny`/`new_warn`/`new_info` count only
findings that are missing from that baseline.

For incremental gating on a legacy codebase, use the `new_*` thresholds instead
of total thresholds:

```toml
[ci]
new_deny = 0
```

```console
cargo-cryptolint --write-baseline baseline.txt
git add baseline.txt
# In CI:
cargo-cryptolint --baseline baseline.txt
```

A ready-to-use GitHub Actions workflow is in
[`.github/workflows/cryptolint.yml`](.github/workflows/cryptolint.yml).

---

## Project configuration

`cargo-cryptolint.toml` lives next to `Cargo.toml` and controls rules,
allowlists, context severity, and CI gates:

```toml
[rules]
"rng-misuse/thread-rng" = "deny"
"weak-hash/md5" = "deny"

[context.tests]
"rng-misuse/thread-rng" = "warn"

[context.benches]
"rng-misuse/thread-rng" = "warn"

[[allowlist]]
rule = "rng-misuse/thread-rng"
path = "benches/"
reason = "Benchmark-only randomness"
expires = "2026-12-31"
```

The full config reference is in the
[tutorial](docs/TUTORIAL.md).

---

## Output schema

JSON reports include a `schema_version` field. The schema is published in
[`schemas/cargo-cryptolint-report-0.17.0.json`](schemas/cargo-cryptolint-report-0.17.0.json).

---

## Development

```console
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo publish --dry-run --allow-dirty
```

---

## License

MIT OR Apache-2.0
