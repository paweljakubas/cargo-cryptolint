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
