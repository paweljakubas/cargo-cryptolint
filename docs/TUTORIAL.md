# cargo-cryptolint Tutorial

A step-by-step guide to using `cargo-cryptolint` on real Rust projects.

**Parts**

1. [Quick shallow dive](#part-1-quick-shallow-dive) — install, run, and fix your first finding.
2. [Deep dive](#part-2-deep-dive) — hands-on examples for every major feature.
3. [CI & workflow](#part-3-ci--workflow) — make the tool part of daily development.
4. [Customization](#part-4-customization) — adapt rules and catalogs to your organization.

The examples in this tutorial live in `examples/tutorial/`. You can run every
command yourself.

---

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

This tutorial ships with a deliberately broken crate in `examples/tutorial/`.
You do not need to create anything; just point the tool at it:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail
```

The `--no-fail` flag keeps the exit code 0 even when deny-level findings are
present. Remove it in CI so violations fail the build.

#### What you will see

The human output starts with a summary like this:

```text
26 finding(s): 1 deny, 25 warn, 0 info
scanned 6 files, parsed 6, 0 errors; 0 suppressed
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
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --format json --no-fail > report.json

# SARIF for GitHub Advanced Security
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --format sarif --no-fail > report.sarif

# Markdown for a human-readable report
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --format markdown --no-fail > report.md
```

#### Key takeaway

A single command gives you a policy-aware scan of your Rust source, dependency
graph, and release metadata. The hard part is not running the tool; it is
deciding what to do with the findings.

*Next: [Chapter 3: Output vocabulary](#chapter-3-output-vocabulary).*
