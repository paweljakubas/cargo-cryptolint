# cargo-cryptolint v0.10.0: from linting to high-assurance crypto supply-chain audits

> A practical roadmap for turning a Rust crypto linter into a tool defense,
> fintech, and critical-infrastructure teams can rely on.

## The problem

Most Rust security tooling is either **reactive** (`cargo-audit` tells you that
a crate you already depend on has a CVE) or **generic** (`clippy` has no notion
of cryptographic policy). What is missing is a **policy gate** that understands
*which* primitives are allowed in *which* context and can stop weak crypto from
being merged in the first place.

`cargo-cryptolint` was built to fill that gap. With v0.10.0 it moves from a
source-level linter to a broader **crypto assurance platform**: supply-chain
audits, audit-ready evidence packages, CI gates, secret scanning, SBOM checks,
and artifact-signing awareness.

## What is new in v0.10.0

### 1. Supply-chain crypto audit

`cargo-cryptolint` now reads `Cargo.lock` and flags cryptographic dependencies
that are known-vulnerable, deprecated, or unmaintained. This is the missing
link between "our code looks fine" and "our dependency tree is still using an
abandoned RSA crate".

### 2. Audit evidence package

Run `--audit-package <dir>` and you get a self-contained folder with:

- All active findings with fingerprints and standards references.
- A cryptographic inventory.
- Rule coverage and catalog snapshots.
- A human-readable Markdown summary.

This is exactly the kind of artifact an assessor or regulator wants to see.

### 3. CI policy-as-code gates

The new `[ci]` config section lets you encode policy directly:

```toml
[ci]
deny = 0
warn = 5
info = 20
new_deny = 0
```

With a baseline and the `new_*` thresholds, the gate can fail only on *new*
findings, making it practical for large legacy codebases.

### 4. Expanded secret detection

The hardcoded-secret rule now recognizes PEM private keys, JWTs, AWS access
keys, GitHub/Slack/Stripe tokens, hex private keys, and BIP-39 seed phrases. An
optional entropy threshold filters low-entropy test placeholders.

### 5. Fuzzing and property tests

Crypto code deserves more than unit tests. v0.10.0 adds `proptest` tests for
core normalization/fingerprint logic and a `cargo-fuzz` skeleton so you can add
dedicated fuzz targets for parsers and FFI boundaries.

### 6. Constant-time and side-channel hardening

The constant-time rule now catches ordering comparisons, `assert_eq!` macros,
and `.clamp()` on secret material. Memory-hygiene rules already cover
static secrets, `mem::forget`, growable buffers, raw pointers, and manual
zeroization.

### 7. SBOM and release signing

Two new rules target release engineering:

- `supply-chain/sbom-metadata` warns when `Cargo.toml` is missing `license` or
  `repository`.
- `artifact-security/unsigned-release` flags GitHub workflows that publish
  releases without signing or checksum steps.

For teams shipping regulated software, these are small checks with outsized
compliance value.

### 8. Hardened AI-assisted remediation

The optional `--ai-fix` / `--ai-explain` integration now retries on transient
failures and validates that the model actually returned a usable suggestion
before accepting it.

## Who is this for?

- **Defense and national-security teams** enforcing CNSA 2.0, ASD, or NIST
  SP 800-131A.
- **Fintech and payment teams** that need to catch weak TLS, predictable
  nonces, and hardcoded secrets before they reach production.
- **Critical-infrastructure and IoT vendors** that must produce SBOMs and
  signed release artifacts.
- **Open-source maintainers** who want a GitHub-native PR gate with SARIF
  output and baseline diffing.

## Try it

```console
$ cargo install --path .
$ cargo cryptolint --init
$ cargo cryptolint
```

Configure authorities, allowlists, and CI thresholds in
`cargo-cryptolint.toml`. See `README.md` and `CHANGELOG.md` for the full
feature set.

## What's next?

v0.10.0 is a consolidation release. The next milestones will focus on
performance benchmarks, additional national-authority catalogs, and a compiled
rule-pack SDK for high-performance custom rules.

If `cargo-cryptolint` helps your team, open an issue or pull request – the
project is MIT/Apache-2.0 and welcomes contributions.
