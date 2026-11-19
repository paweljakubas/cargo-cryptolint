## Part 1: Quick shallow dive

### Chapter 1: Why `cargo-cryptolint` exists

Most Rust teams already use three lines of defense:

1. **`cargo-audit` / `cargo-deny`** — flag *known* vulnerable crate versions.
2. **`clippy`** — flag general Rust quality issues.
3. **Code review** — humans catch design mistakes.

That leaves a big gap: **cryptographic policy**. A crate can be up to date and
compile cleanly while still using MD5, deriving `Debug` on a secret key, or
calling `thread_rng()` for a long-lived nonce. Those are not bugs in the Rust
sense; they are security-policy violations.

`cargo-cryptolint` is a source-level policy gate. It reads your Rust code with
the same parser Rust uses (`syn`) and checks it against rules derived from
standards such as NIST SP 800-131A, BSI TR-02102-2, CNSA 2.0, and common
CWEs. When a rule fires, it tells you:

- **What** is wrong.
- **Why** it matters (the attack).
- **How** to fix it.
- **Which** standard or CWE it violates.
- A **stable fingerprint** so you can track it in baselines.

#### What this tutorial assumes

- You know basic Rust and `cargo`.
- You are comfortable reading `Cargo.toml`.
- You do not need to be a cryptographer. Each chapter explains the crypto
  concept only as far as necessary to act on the finding.

#### How to read this tutorial

Each chapter has:

- **Rationale** — why the topic matters.
- **Example** — bad code that triggers a finding.
- **Command** — how to scan it.
- **Fix** — corrected code or configuration.
- **Key takeaway** — one sentence to remember.

Run the commands in the repository root so that the example crate paths match.

---

*Next: [Chapter 2: Install and first scan](#chapter-2-install-and-first-scan).*

---

### Chapter 2: Install and first scan

#### Rationale

You cannot fix what you cannot see. The first scan gives you a baseline of
where your project stands against your cryptographic policy. Even on a mature
project, the first run usually surfaces a few surprises: a test fixture with a
hardcoded key, a benchmark using `thread_rng()`, or a transitive dependency with
a known advisory.

#### Install the tool

From the repository root:

```console
cargo install --path .
```

This builds and installs the `cargo-cryptolint` binary. It also registers as a
Cargo subcommand, so you can type either `cargo-cryptolint` or
`cargo cryptolint`.

> **Cargo subcommand nuance:** `cargo cryptolint` (with a space) is handled by
> Cargo itself. The binary receives the arguments after the subcommand name.
> `cargo-cryptolint` (with a hyphen) is the standalone binary. Both work the
> same way.

#### Create or use the tutorial crate

This tutorial ships with deliberately broken mini crates under
`examples/tutorial/`. You do not need to create anything; just point the tool at
the chapter you are reading:

```console
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml --no-fail
```

The `--no-fail` flag keeps the exit code 0 even when deny-level findings are
present. Remove it in CI so violations fail the build.

#### What you will see

The human output starts with a summary like this:

```text
2 finding(s): 2 deny, 0 warn, 0 info
scanned 1 files, parsed 1, 0 errors; 0 suppressed
```

Then each finding is printed with:

- Severity and rule ID, e.g. `error[rng-misuse/thread-rng]`.
- File location and a snippet with `^^^` under the offending code.
- `= attack:` — the security consequence.
- `= help:` — the recommended fix.
- `= refs:` — standards and CWEs.
- `= short id:` — stable short ID like `CR007`.
- `= fingerprint:` — stable hash for baseline tracking.

#### Try a few output formats

```console
# JSON for scripts and CI
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml --format json --no-fail > report.json

# SARIF for GitHub Advanced Security
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml --format sarif --no-fail > report.sarif

# Markdown for a human-readable report
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml --format markdown --no-fail > report.md
```

#### Key takeaway

A single command gives you a policy-aware scan of your Rust source, dependency
graph, and release metadata. The hard part is not running the tool; it is
deciding what to do with the findings.

*Next: [Chapter 3: Output vocabulary](#chapter-3-output-vocabulary).*

---

### Chapter 3: Output vocabulary

#### Rationale

Security tools are noisy if you do not understand their language. Learning the
output format once lets you triage findings quickly and write precise allowlists
or suppressions.

#### A sample finding

```text
error[rng-misuse/thread-rng]: thread_rng is not suitable for keys or nonces
  --> src/lib.rs:20:5
   |
20 |     thread_rng().fill_bytes(&mut buffer);
   |     ^^^^^^^^^^^^
   |
     = attack: ThreadRng is a CSPRNG, but it is not fork-safe; its state may be duplicated across process forks or VM snapshots, breaking uniqueness assumptions for keys and nonces.
     = help: Use rand::rngs::OsRng or another fork-aware CSPRNG for cryptographic keys and nonces.
     = refs: Rust rand book: CSPRNGs, CWE-338
     = cwe: CWE-338
     = exploit scenario: An adversary who shares the runtime can predict or influence non-fork-safe random material.
     = mitre: T1120, T1005
     = d3fend: D3-CP, D3-MAN
     = red-team procedure: Predict or influence the non-fork-safe RNG output in a shared runtime, then derive keys or nonces that the application will use.
     = cvss: 6.8 CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N
     = blue-team: Monitor CI for non-cryptographic RNG imports and flag static or repeated nonce values.
     = sdlc: Use CryptoRng traits, a CSPRNG, and unique nonces generated from a counter or random source.
     = confidence: high
     = short id: CR007
     = fingerprint: blake3:139a349dfe3944918f665a76effcfcf4
```

#### Field-by-field

| Field | Meaning |
|-------|---------|
| `error[...]` | Severity (`error` = deny, `warning` = warn, `info` = info) plus rule ID. |
| `--> src/...` | File, line, and column of the finding. |
| `^^^` | The exact span of code that triggered the rule. |
| `attack` | Why this is a security problem. |
| `help` | The concrete fix or alternative. |
| `refs` | Standards, RFCs, and CWEs for auditors. |
| `cwe` | Primary CWE code. Use `--cwe CWE-338` to filter reports. |
| `confidence` | `high`, `medium`, or `low`. Low-confidence findings are more likely to be false positives. |
| `short id` | Stable short identifier (e.g. `CR007`). Easier to remember and filter than the full rule ID. |
| `fingerprint` | Stable hash of the finding. Used for baselines and allowlists. |

#### Severity levels

- **deny** — Policy violation. The tool exits non-zero unless `--no-fail` is used.
- **warn** — Suspicious pattern that needs human review.
- **info** — Context or catalog information, e.g. that a primitive is transitional.

Severity can be overridden in `cargo-cryptolint.toml`, by policy profile, or by
file context (`production`, `tests`, `benches`, `examples`).

#### JSON equivalent

```json
{
  "rule_id": "rng-misuse/thread-rng",
  "short_id": "CR007",
  "severity": "deny",
  "confidence": "high",
  "message": "thread_rng is not suitable for keys or nonces",
  "attack": "ThreadRng is a CSPRNG, but it is not fork-safe...",
  "help": "Use rand::rngs::OsRng or another fork-aware CSPRNG...",
  "references": ["Rust rand book: CSPRNGs", "CWE-338"],
  "cwe": "CWE-338",
  "location": { "path": "src/lib.rs", "line": 20, "column": 5 },
  "snippet": "thread_rng().fill_bytes(&mut buffer);",
  "fingerprint": "blake3:139a349dfe3944918f665a76effcfcf4"
}
```

#### Key takeaway

Every finding tells you *what*, *why*, *how*, and *where* to track it. Treat the
`fingerprint` as the stable ID for baselines and allowlists.

*Next: [Chapter 4: Your first fix](#chapter-4-your-first-fix).*

---

### Chapter 4: Your first fix

#### Rationale

Reading findings is only useful if you act on them. The simplest way to build
trust in the tool is to fix one finding end to end and see it disappear on the
next scan.

#### Bad code

Open `examples/tutorial/ch04-first-fix/src/lib.rs`:

```rust
use rand::thread_rng;
use rand_core::RngCore;

pub fn bad_generate_iv() -> [u8; 12] {
    let mut buffer = [0u8; 12];
    thread_rng().fill_bytes(&mut buffer);
    buffer
}
```

`thread_rng()` is a fast, cryptographically secure random number generator, but
it is **not fork-safe**. If the process forks or is snapshotted, the RNG state
can be duplicated, producing the same "random" values in two places. For
cryptographic keys and nonces, that breaks uniqueness assumptions.

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/ch04-first-fix/Cargo.toml --no-fail
```

You will see `error[rng-misuse/thread-rng]` on `bad_generate_iv`.

#### Fixed code

The same file contains the corrected version:

```rust
pub fn fixed_generate_iv() -> [u8; 12] {
    let mut buffer = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    buffer
}
```

`OsRng` reads from the operating system's entropy source. It is slower than
`thread_rng()`, but it is fork-safe and the right choice for keys and nonces.

#### Re-scan

```console
cargo-cryptolint --manifest-path examples/tutorial/ch04-first-fix/Cargo.toml --no-fail
```

Only `bad_generate_iv` is reported. `fixed_generate_iv` is clean.

#### What about exit codes?

Run without `--no-fail`:

```console
cargo-cryptolint --manifest-path examples/tutorial/ch04-first-fix/Cargo.toml
echo $?   # prints 1 because deny-level findings exist
```

In CI you omit `--no-fail` so the build fails on policy violations.

#### Key takeaway

Most findings are mechanical: replace `thread_rng()` with `OsRng`, replace MD5
with SHA-256, remove `Debug` from a secret type. The tool points to the exact
line; you apply the known-good pattern.

---

*End of Part 1. Next: [Part 2: Deep dive](part2.md).*

---

