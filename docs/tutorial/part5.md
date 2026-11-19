## Part 5: Audit hardening

The previous parts showed how to find and fix issues. This part turns the output
into evidence an auditor, customer, or regulator can trust: reproducible runs,
comparisons over time, standards mapping, supply-chain context, reviewer notes,
CI tooling, and deeper cryptographic analysis.

### Chapter 21: Reproducible audit evidence packages

#### Rationale

An audit package is only useful if a reviewer can reproduce the run. Beyond the
findings themselves, the reviewer needs to know which tool version, schema, and
source revision produced the report.

Since the last release, `cargo-cryptolint` embeds a `metadata.json` file in
every audit package. It records:

- tool name and version
- schema version
- the exact command line
- the scanned path and manifest path
- the generation timestamp
- the git commit (if available)
- the `rustc` version
- the CI run URL (when running in GitHub Actions or GitLab CI)

#### Demonstration

Generate an audit package from the CI tutorial:

```console
cargo run --bin cargo-cryptolint -- --manifest-path examples/ci-tutorial/Cargo.toml \
  --no-fail --audit-package /tmp/ci-audit
```

Inspect the metadata:

```console
cat /tmp/ci-audit/metadata.json
```

You will see JSON such as:

```json
{
  "tool_name": "cargo-cryptolint",
  "tool_version": "0.14.0",
  "schema_version": "0.14.0",
  "command": "target/debug/cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml --no-fail --audit-package /tmp/ci-audit",
  "scanned_path": "examples/ci-tutorial",
  "manifest_path": "examples/ci-tutorial/Cargo.toml",
  "generated_at": "2026-11-13T...",
  "git_commit": "9d1fd82...",
  "rustc_version": "rustc 1.85.0 ...",
  "ci_run_url": null
}
```

The `summary.md` file now repeats the same fields in human-readable form.

#### Why this matters

If an auditor challenges a finding six months later, you can point to the exact
revision, toolchain, and command that produced it. No guessing.

#### Key takeaway

Audit evidence must be reproducible. Always ship `metadata.json` alongside
findings.

---

### Chapter 22: Comparing audit packages over time

#### Rationale

A single scan tells you what is wrong today. A sequence of scans tells you
whether the project is getting better or worse. Regulators and customers often
ask: “What changed since the last audit?”

`cargo-cryptolint` can compare two audit packages with `--diff-packages` and
produce a Markdown diff showing resolved, introduced, and unchanged findings.

#### Demonstration

Generate an old and a new package from the same project (imagine the new package
was produced after fixing the MD5 call):

```console
cargo run --bin cargo-cryptolint -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml \
  --audit-package /tmp/old-audit
```

For the new run, use the same fixture in this demonstration:

```console
cargo run --bin cargo-cryptolint -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml \
  --audit-package /tmp/new-audit
```

Compare them:

```console
cargo run --bin cargo-cryptolint -- --diff-packages /tmp/old-audit /tmp/new-audit
```

The output is a Markdown report:

```markdown
# Audit Package Diff

- **old package**: `/tmp/old-audit`
- **new package**: `/tmp/new-audit`

| Metric | Count |
|--------|-------|
| resolved | 0 |
| introduced | 0 |
| unchanged | 3 |

## Unchanged findings

- `blake3:1a0e7f0cadac64987e6ca53407e1340a` — MD5 is cryptographically broken (`weak-hash/md5`)
- `blake3:81910b1c2e8abfc92901f912f8858e8e` — MD5 is cryptographically broken (`weak-hash/md5`)
- `blake3:d1a983ac3a5cd2e5ff4bbfb34304bc54` — MD5 is cryptographically broken (`weak-hash/md5`)
```

In a real workflow, the resolved count goes up when a team fixes findings and
the introduced count goes up when new code violates policy.

#### Key takeaway

Keep every audit package as a release artifact and diff consecutive packages to
prove progress.

---

### Chapter 23: Compliance and standards mapping

#### Rationale

Auditors rarely speak in terms of `weak-hash/md5`. They speak in terms of NIST,
BSI, PCI-DSS, and CWEs. If a tool cannot map findings to those frameworks, the
team has to translate the report by hand.

`cargo-cryptolint` can emit a compliance matrix that lists every standard the
tool knows about and marks each one **pass** or **fail** based on the current
findings.

#### Demonstration

Run the compliance report against the weak-hash fixture:

```console
cargo run --bin cargo-cryptolint -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml \
  --format compliance --no-fail
```

The output begins with a table:

```markdown
# Cryptographic Compliance Matrix

| Standard | Status | Findings |
|----------|--------|----------|
| NIST-SP-800-131A | fail | 3 |
| RFC-6151 | fail | 3 |
| CWE-327 | fail | 3 |
```

Standards with no findings are listed as `pass`. Each failing standard is
followed by the exact findings that violate it, including file and line number.

#### Why this matters

You can paste the matrix directly into an audit response or attach it to a
compliance ticket. It turns a technical lint report into evidence that maps to
controls.

#### Key takeaway

A finding is only useful if you can explain which rule it breaks. The compliance
matrix does that automatically.

---

### Chapter 24: Supply-chain evidence in audit packages

#### Rationale

A cryptographic audit is not complete if you only look at source code. The
`Cargo.lock` defines which crates actually end up in the binary, including
transitive dependencies. If a dependency is vulnerable, deprecated, or
unmaintained, the binary inherits that risk.

Every audit package now contains `dependencies.json`, a snapshot of every
package recorded in `Cargo.lock` at the time of the scan.

#### Demonstration

Generate an audit package for the supply-chain tutorial crate:

```console
cargo run --bin cargo-cryptolint -- --manifest-path examples/tutorial/ch11-supply-chain/Cargo.toml \
  --no-fail --audit-package /tmp/tutorial-audit
```

Inspect the supply-chain snapshot:

```console
cat /tmp/tutorial-audit/dependencies.json
```

You will see an array of packages, including the pinned deprecated `md5` crate:

```json
[
  {
    "name": "md5",
    "version": "0.7.0"
  }
]
```

The `summary.md` file also reports the total number of locked packages so a
reviewer can see the size of the dependency surface at a glance.

#### Why this matters

If someone later asks, “Was the deprecated `md5` crate present when this audit
was produced?” you can answer with the exact `Cargo.lock` snapshot captured in
the package.

#### Key takeaway

Audit packages must include the `Cargo.lock` snapshot so the supply chain can be
reconstructed long after the code has moved on.

---

### Chapter 25: Auditor notes and triage

#### Rationale

Automated tools flag *possible* problems; humans decide whether each finding is
a true positive, false positive, or accepted risk. That decision needs to travel
with the report so the next reviewer does not re-triage the same line.

`cargo-cryptolint` supports `--audit-notes`: a JSON file that maps a finding
fingerprint to a `{status, note}` object. The note is included in human, JSON,
and audit-package output.

#### Demonstration

First, find the fingerprint of the MD5 finding:

```console
./target/debug/cargo-cryptolint --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml \
  --format json --no-fail | jq '.findings[0].fingerprint'
```

Create a notes file:

```json
{
  "blake3:d1a983ac3a5cd2e5ff4bbfb34304bc54": {
    "status": "true-positive",
    "note": "Confirmed: this MD5 usage signs legacy payloads."
  }
}
```

Run with the notes:

```console
cargo run --bin cargo-cryptolint -- --manifest-path tests/fixtures/weak_hash_md5/Cargo.toml \
  --audit-notes /tmp/notes.json --no-fail
```

The human report now includes:

```text
     = auditor status: true-positive
     = auditor note:
     |   Confirmed: this MD5 usage signs legacy payloads.
```

#### Key takeaway

Triage decisions are evidence. Attach them to the stable fingerprint so they
survive code formatting and line-number changes.

---

### Chapter 26: Pre-commit scanning

#### Rationale

The cheapest time to catch a policy violation is before the commit is even
created. Running the full project scan on every commit is fine for CI, but a
pre-commit hook should look only at the files you are about to commit so it
finishes in milliseconds.

`cargo-cryptolint` provides a `--pre-commit` mode that runs `git diff
--name-only --cached` and scans only the staged `.rs` files.

#### Demonstration

Stage a file and scan only staged files:

```console
git add examples/ci-tutorial/src/lib.rs
cargo run --bin cargo-cryptolint -- --manifest-path examples/ci-tutorial/Cargo.toml \
  --pre-commit --no-fail
```

Only findings in `examples/ci-tutorial/src/lib.rs` will be reported. Unstaged
files and files outside the diff are ignored.

A typical pre-commit hook entry looks like:

```yaml
repos:
  - repo: local
    hooks:
      - id: cargo-cryptolint
        name: cargo-cryptolint
        entry: cargo-cryptolint --pre-commit
        language: system
        pass_filenames: false
        stages: [pre-commit]
```

#### Key takeaway

Use `--pre-commit` to keep the commit fast while still enforcing cryptographic
policy on the code you are about to merge.

---

### Chapter 27: Detecting nonce reuse

#### Rationale

A secure nonce must be unique per encryption under the same key. Reusing a nonce
with AES-GCM, ChaCha20-Poly1305, or any stream cipher can leak plaintexts and
forgery capabilities. This is a subtle bug because the code compiles and tests
pass.

`cargo-cryptolint` includes an experimental `rng-misuse/nonce-reuse` rule that
looks inside a single function for the same `nonce` or `iv` variable being
passed to more than one encryption call.

#### Demonstration

Look at `tests/fixtures/nonce_reuse/src/lib.rs`:

```rust
pub fn reuse_nonce() {
    let aead = Aead;
    let nonce = [0u8; 12];
    let _ = aead.encrypt(&[], &nonce, b"hello");
    let _ = aead.encrypt(&[], &nonce, b"world");
}
```

Scan it:

```console
cargo run --bin cargo-cryptolint -- --manifest-path tests/fixtures/nonce_reuse/Cargo.toml \
  --no-fail
```

You will see:

```text
warning[rng-misuse/nonce-reuse]: nonce/IV variable `nonce` may be reused across multiple encryption calls
warning[rng-misuse/nonce-reuse]: nonce/IV variable `nonce` may be reused across multiple encryption calls
```

The rule fires once per encryption call, so this fixture produces two
nonce-reuse warnings. The scan also reports `rng-misuse/predictable-nonce` for the
all-zero value and an SBOM metadata warning for the fixture crate.

The rule is conservative: it only fires when the same local variable is reused
inside one function. Cross-function reuse and reuse via mutable buffers are
harder problems for future releases, but this catches the most common mistake.

#### Key takeaway

Treat every nonce as single-use. If you see `&nonce` twice in the same
function, stop and verify that the key is different each time.

---

## Closing

You now have a working understanding of `cargo-cryptolint`: how to scan a
project, interpret findings, fix common mistakes, integrate the tool into CI,
customize it for your organization, and produce hardened audit evidence.

Continue to [Part 6: Adversarial assurance & audit operations](part6.md) to learn
how to enrich findings with adversary metadata, export Sigma rules, build
blue-team reports, measure maturity, verify fixes, and produce attestations.

For a concise reference, see the [README](../../README.md). For the complete rule set
and configuration options, see the source code and the JSON schema in
[`schemas/cargo-cryptolint-report-0.14.0.json`](../../schemas/cargo-cryptolint-report-0.14.0.json).

Happy secure coding!
