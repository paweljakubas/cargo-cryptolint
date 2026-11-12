# cargo-cryptolint

Source-level cryptographic policy enforcement for Rust.

## Why

Existing Rust tooling is reactive or generic:

- `cargo-audit` / `cargo-deny` flag known-vulnerable versions and licenses.
- `clippy` and `semgrep` do not understand cryptographic policy.
- Inventory scanners answer "what crates do we depend on", not "what crypto
  are we actually using, and is it allowed here".

`cargo-cryptolint` is intended to be a **deny-by-default, cargo-native policy
gate**: catch new uses of weak cryptography in a pull request, with auditable
allowlists (`reason`, `expires`, `ticket`) and standards references.

## Current scope

- Rust source scanning via `syn` (workspace/package aware).
- Rules: MD5, SHA-1, DES, RC4, RSA < 2048, deprecated curves, `thread_rng`
  for long-lived key material, hardcoded secrets, weak TLS/SSL protocols, and
  banned crate imports.
- `cargo-cryptolint.toml` project policy + reusable policy files/profiles
  (`default`, `nist-sp-800-131a`, `pqc-ready`, `bsi`, `fips-140-3`), with `extends` support.
- Per-rule configuration (thresholds, patterns, blocklists) for adaptable policies.
- CWE mapping for every built-in rule and `--cwe` filtering.
- Global config toggles: `audit`, `show_suppressed`, `show_allowed`, `ignore_suppressions`.
- External TOML rule packs for organization-specific or experimental rules.
- Mechanical auto-fix suggestions for safe replacements.
- Intra- and cross-function secret taint analysis: detect when secret-typed
  values reach logging, serialization, cloning, or network sinks, including
  through helper functions. Field-sensitive tracking avoids false positives on
  non-secret struct fields, and call-site minimization collapses redundant
  transitive exposure chains.
- AI-assisted remediation: optional `--ai-fix` and `--ai-explain` flags that
  ask a local Ollama or OpenAI-compatible endpoint for suggested fixes and
  explanations, rendered in human, JSON, and SARIF reports.
- Cryptographic inventory (`--inventory`): enumerate hashes, ciphers, AEADs,
  signatures, KEMs/KEXs, KDFs, RNGs, and MACs with JSON/CSV/human output and a
  built-in PQC readiness score.
- Constant-time / side-channel rule (`secret-lifecycle/constant-time`) that
  flags `==`, `!=`, ordering comparisons, `if`, `match`, `assert_eq!` /
  `assert_ne!` macros, and comparison methods (`cmp`, `min`, `max`, `clamp`) on
  secret material.
- Secret lifecycle rules for `Debug`, `Display`, `Clone`, `Copy`, `Serialize`,
  and missing `Zeroize` on secret-like types.
- Memory hygiene rules for static secrets, `mem::forget`, `ManuallyDrop`,
  `Vec`/`String` conversions, raw pointers, manual zeroization,
  `clear()`/`shrink_to_fit()`/`truncate()`/`resize(0, …)`, `Box::leak`,
  `Box::into_raw`, and unsafe blocks touching secrets.
- GitHub Actions annotation output (`--format github`) for native PR review
  integration.
- Recommendation catalog for cryptographic primitives with selectable authorities
  (`nist-sp-800-131a` default, `bsi`, `cnsa-2.0`, `anssi`, `sogis`, `pci-dss-v4`,
  `enisa-2024`, `mozilla-modern`, `asd`) and support for custom TOML catalogs via
  `--recommendations-file`.
- Catalog-driven policy rule (`crypto-catalog/primitive`) that flags
  disallowed, legacy, and transitional primitives using the configured authority.
- Supply-chain audit rules (`supply-chain/*`) that scan `Cargo.lock` for
  vulnerable, deprecated, and unmaintained cryptographic dependencies.
- SBOM metadata rule (`supply-chain/sbom-metadata`) that warns when
  `Cargo.toml` lacks `license`/`license-file` or `repository`.
- Artifact signing rule (`artifact-security/unsigned-release`) that flags
  GitHub release workflows that do not sign or checksum artifacts.
- Expanded hardcoded-secret detection: API keys, passwords, tokens, AWS/GitHub/
  Slack/Stripe credentials, PEM private keys, JWTs, hex private keys, and BIP-39
  seed phrases, with optional entropy filtering.
- Built-in compliance profiles: `default`, `nist-sp-800-131a`, `pqc-ready`,
  `bsi`, `fips-140-3`, and `cnsa-2.0`.
- Context-aware severity: different rule severities for production, tests, benches, and examples.
- Parallel file scanning via `rayon`.
- Allowlist with justification and expiry.
- Baseline/diff mode for pull requests.
- Property-based tests (`proptest`) and a `cargo-fuzz` harness skeleton in `fuzz/`
  for fuzzing crypto-critical code paths.
- Audit evidence package (`--audit-package <dir>`) bundling findings, inventory,
  rule coverage, and recommendation catalog for auditors.
- CI policy-as-code gates (`[ci]` in config) to fail builds on deny/warn/info
  thresholds, including *new* findings when a baseline is provided.
- Step-by-step tutorial (`docs/TUTORIAL.md`) with runnable example code in
  `examples/tutorial/`.
- Human, JSON, SARIF, CSV, and JUnit XML output with a stable, versioned JSON schema.

## High-assurance use cases

`cargo-cryptolint` is designed for environments where cryptography is
business-critical and mistakes are expensive:

- **Defense / national-security software** – enforce CNSA 2.0, ASD, or
  NIST SP 800-131A catalog rules; catch constant-time and memory-hygiene
  side-channels before they reach review.
- **Fintech and payment systems** – flag weak TLS, predictable nonces,
  deprecated RSA padding, and hardcoded secrets in CI.
- **Critical infrastructure / IoT firmware** – generate SBOM-ready inventory,
  audit evidence packages, and supply-chain metadata checks for regulated
  releases.
- **Open-source maintainers** – use baseline/diff mode and GitHub Actions
  annotations to block only *new* crypto policy violations in pull requests.

## Planned features

- Compiled rule-pack SDK for high-performance custom rules.
- Cross-crate alias and trait-bound analysis.
- IDE/LSIF integration and GitHub Advanced Security SARIF upload.
- Additional policy profiles.

## Usage (current skeleton)

```console
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format json
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format sarif
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format csv
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format junit
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format sarif --baseline previous.sarif.json
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --baseline fingerprints.txt
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --write-baseline fingerprints.txt
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --policy nist-sp-800-131a
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --policy nist-sp-800-131a
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --policy bsi
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --policy my-org-crypto-policy.toml
$ cargo run -- --manifest-path tests/fixtures/inventory/Cargo.toml --recommendations cnsa-2.0
$ cargo run -- --manifest-path tests/fixtures/rules_pack/Cargo.toml --rules-pack tests/fixtures/rules_pack/pack.toml
$ cargo run -- --manifest-path tests/fixtures/fixable/Cargo.toml --dry-run-fix
$ cargo run -- --manifest-path tests/fixtures/fixable/Cargo.toml --fix
$ cargo run -- --manifest-path tests/fixtures/simple/Cargo.toml --debug-files
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --ai-explain
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --ai-fix --format json
$ cargo run -- --manifest-path tests/fixtures/inventory/Cargo.toml --inventory
$ cargo run -- --manifest-path tests/fixtures/inventory/Cargo.toml --inventory --format json
$ cargo run -- --manifest-path tests/fixtures/supply_chain/Cargo.toml --no-fail
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --format github
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --audit-package /tmp/audit-evidence
$ cargo run -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml --config ci-policy.toml
```

Example `ci-policy.toml`:

```toml
[ci]
deny = 0
warn = 10
new_deny = 0
```

Generate a starter policy file:

```console
$ cargo run -- --init
```

### Reusable policies

Use `--policy <path>` to load a shared organizational policy, or `--policy
<profile>` to select a built-in profile (`default`, `nist-sp-800-131a`,
`pqc-ready`, `bsi`, `fips-140-3`, `cnsa-2.0`). Policies compose with `extends`
and are merged with the project `cargo-cryptolint.toml`, so a central security
team can publish defaults while individual projects add allowlist exceptions.

```toml
# my-org-crypto-policy.toml
extends = "nist-sp-800-131a"

[rules]
"weak-hash/md5" = "warn"
"rng-misuse/thread-rng" = "warn"

[[allowlist]]
rule = "rng-misuse/thread-rng"
path = "benches/"
reason = "Benchmark-only, not security sensitive"
expires = "2026-12-31"
```

```console
$ cargo cryptolint --policy my-org-crypto-policy.toml
```

### Recommendation catalogs

Choose the cryptographic recommendation authority that drives the inventory
approval column and the `crypto-catalog/primitive` rule. Built-in authorities
are `nist-sp-800-131a` (default), `bsi`, `cnsa-2.0`, `anssi`, `sogis`,
`pci-dss-v4`, `enisa-2024`, `mozilla-modern`, and `asd`. You can also supply a
custom TOML catalog with `--recommendations-file`.

```toml
[recommendations]
authority = "bsi"
# file = "my-org-crypto-catalog.toml"
```

```console
$ cargo cryptolint --recommendations bsi
$ cargo cryptolint --recommendations-file my-org-crypto-catalog.toml
```

A custom catalog looks like:

```toml
authority = "my-org"

[[recommendations]]
family = "hash"
name = "LegacyHash"
approval = "forbidden"
replacement = "SHA-256"
note = "LegacyHash is no longer approved by our security team."
```

### External rule packs

Add custom rules without recompiling `cargo-cryptolint` by loading a TOML rule
pack with `--rules-pack <path>`. Each rule can match by AST path (`crate` +
`type`) or by a regular expression over the source text.

```toml
name = "my-org-pack"
version = "0.1.0"

[[rules]]
id = "my-org/no-md5"
severity = "deny"
message = "MD5 is not allowed in production code"
attack = "Collision attacks allow forged artifacts."
help = "Use SHA-256 or BLAKE3."
references = ["CWE-327"]

[rules.matches.path]
crate = "md5"
type = "Md5"

[[rules]]
id = "my-org/no-deprecated-api"
severity = "warn"
message = "Deprecated crypto API call"

[rules.matches.regex]
pattern = "deprecated_crypto::"
```

```console
$ cargo cryptolint --rules-pack my-org-rules.toml
```

Rule packs are reported in JSON/SARIF metadata alongside built-in rules.

### Auto-fix

`cargo-cryptolint` can apply safe mechanical fixes:

```console
$ cargo cryptolint --dry-run-fix   # preview changes
$ cargo cryptolint --fix           # apply changes
```

Currently supported:

- `thread_rng()` → `OsRng` (with `use rand::rngs::OsRng;` insertion)
- RSA key size literals below 2048 → `2048`

Fixes are attached to findings in JSON/SARIF output under `fixes`.

### Context-aware severity

Different parts of a codebase can have different risk profiles. Use the
`[context]` tables in `cargo-cryptolint.toml` to downgrade (or upgrade)
severity for tests, benches, examples, or production code.

```toml
[rules]
"rng-misuse/thread-rng" = "deny"

[context.tests]
"rng-misuse/thread-rng" = "warn"

[context.benches]
"rng-misuse/thread-rng" = "warn"
```

Context is determined from the file path: `tests/`, `benches/`, `examples/`,
and everything else is treated as `production`. Scan test/bench files with
`--include-tests`.

### Per-rule configuration

Rules can accept parameters in addition to severity. This keeps cryptographic
policy configurable without writing new Rust code.

```toml
[rules]
"weak-rsa/key-size" = { severity = "deny", min_bits = 2048 }
"insecure-tls/weak-protocol" = { severity = "warn", weak_protocols = ["Sslv2", "Sslv3", "Tlsv1_0", "Tlsv1_1"] }
"secret-lifecycle/hardcoded-secret" = { severity = "warn", entropy_threshold = 3.0 }
```

### CWE mapping and filtering

Every built-in rule reports a primary CWE code. Use `--cwe CWE-327,CWE-326` to
report only findings in those classes, or inspect the `cwe` field in JSON/SARIF.

### Global toggles

The `[global]` section and matching CLI flags control tool-wide behavior:

```toml
[global]
audit = false
show_suppressed = false
show_allowed = false
ignore_suppressions = false
```

- `--audit`: reserved for future extra/noisy checks.
- `--show-suppressed` / `--show-allowed`: merge suppressed or allowlisted
  findings into the main report.
- `--ignore-suppressions`: treat suppressed findings as active.

### Import blocklist

Flag banned crate imports at the source boundary:

```toml
[[import-blocklist]]
crate = "md5"
severity = "warn"
message = "Importing the md5 crate is discouraged"

[[import-blocklist]]
crate = "sha1"
severity = "deny"
message = "SHA-1 is deprecated"
```

### AI-assisted remediation

Optional AI suggestions can be attached to findings with `--ai-fix` and/or
`--ai-explain`. By default the tool talks to a local Ollama endpoint, so no
remote API key is required unless you opt into a cloud provider.

```toml
[ai]
provider = "ollama"
model = "codellama"
base_url = "http://localhost:11434/v1"

# Or for OpenAI / any compatible endpoint:
# provider = "openai"
# model = "gpt-4o-mini"
# base_url = "https://api.openai.com/v1"
# api_key = "..."
```

```console
$ cargo cryptolint --ai-explain
$ cargo cryptolint --ai-fix --format json
```

Suggestions appear as `ai_fix` and `ai_explanation` in JSON/SARIF and as
`ai-fix`/`ai-explanation` lines in human output.

HTTP requests retry automatically on transport or 5xx errors, and responses
without a code block or explanation are rejected so the fallback provider (if
configured) can take over.

## Installation

From crates.io (once published):

```console
$ cargo install cargo-cryptolint
$ cargo cryptolint --init
$ cargo cryptolint
```

From source:

```console
$ cargo install --path .
$ cargo cryptolint --init
$ cargo cryptolint --debug-files
```

## CI integration

See [`.github/workflows/cryptolint.yml`](.github/workflows/cryptolint.yml) for a
ready-to-use GitHub Actions workflow. It builds `cargo-cryptolint` from source,
runs the scan as a PR gate, uploads the SARIF output as an artifact, and sends
it to the GitHub Security tab.

```yaml
- name: Run cargo-cryptolint
  run: cargo run --

- name: Generate SARIF
  if: always()
  run: cargo run -- --format sarif > cargo-cryptolint.sarif

- name: Upload SARIF artifact
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: cargo-cryptolint.sarif
    path: cargo-cryptolint.sarif

- name: Upload SARIF to GitHub Security tab
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cargo-cryptolint.sarif
    category: cargo-cryptolint
```

For diff-only gating, store a baseline and run:

```console
$ cargo run -- --write-baseline baseline/cargo-cryptolint.baseline
$ cargo run -- --baseline baseline/cargo-cryptolint.baseline
```

SARIF baselines are also supported for compatibility.

## Output schemas

JSON reports include a `schema_version` field and a `metadata` block listing
every rule. The JSON schema is published in
[`schemas/cargo-cryptolint-report-0.11.0.json`](schemas/cargo-cryptolint-report-0.11.0.json).
SARIF output namespaces tool-specific extensions under `cargoCryptolint` so it
remains compatible with generic SARIF consumers. CSV and JUnit XML output are
also available for spreadsheet and CI consumption.

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --all-targets
```

### Fuzzing and property testing

Property-based tests live alongside unit tests (e.g. `src/fingerprint.rs`).
They run with the normal `cargo test --all-targets` command.

A `cargo-fuzz` skeleton is provided in `fuzz/`. It requires a nightly toolchain
and `cargo-fuzz`:

```console
$ rustup toolchain install nightly
$ cargo install cargo-fuzz
$ cargo +nightly fuzz run fingerprint
```

Extend `fuzz/fuzz_targets/` with additional targets for crypto parsers, decoders,
or FFI wrappers as the project grows.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
