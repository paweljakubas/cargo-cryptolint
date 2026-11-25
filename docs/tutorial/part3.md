## Part 3: CI & workflow

### Chapter 15: Project config file

#### Rationale

A command-line flag is fine for a one-off scan, but projects need a checked-in
policy. `cargo-cryptolint.toml` lives next to `Cargo.toml` and lets you:

- Override rule severities.
- Set different severities for production, tests, benches, and examples.
- Configure allowlists, CI gates, AI providers, and custom catalogs.

This keeps policy in version control and makes CI deterministic.

#### Example project

The `examples/ci-tutorial/` crate contains a small library with intentional
findings and a project config file:

```toml
# examples/ci-tutorial/cargo-cryptolint.toml

[rules]
"weak-hash/md5" = "deny"
"rng-misuse/thread-rng" = "deny"

[context.tests]
"rng-misuse/thread-rng" = "warn"

[context.benches]
"rng-misuse/thread-rng" = "warn"
```

The source file at `examples/ci-tutorial/src/lib.rs` uses `md5::Md5` and
`thread_rng()`:

```rust
use md5::Md5;
use md5::Digest as _;

pub fn checksum(data: &[u8]) -> Vec<u8> {
    let _ = Md5::digest(data);
    data.to_vec()
}

#[cfg(test)]
mod tests {
    use rand::thread_rng;
    use rand_core::RngCore;

    #[test]
    fn generate_iv() {
        let mut iv = [0u8; 12];
        thread_rng().fill_bytes(&mut iv);
        assert_ne!(iv, [0u8; 12]);
    }
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml --no-fail
```

Because the config loads automatically, `weak-hash/md5` and
`rng-misuse/thread-rng` are deny-level. The `thread_rng()` call is inside a
`#[cfg(test)]` block in `src/lib.rs`, which is still classified as production
unless you run with `--include-tests`. If you move that code to
`tests/integration.rs` and run with `--include-tests`, the
`[context.tests]` override downgrades it to a warning.

#### Key takeaway

Put your policy in `cargo-cryptolint.toml` so every developer and CI runner uses
the same rules.

*Next: [Chapter 16: CI gates and baselines](#chapter-16-ci-gates-and-baselines).*

---

### Chapter 16: CI gates and baselines

#### Rationale

In a large codebase, fixing every finding immediately is unrealistic. CI gates
let you enforce *zero new violations* while you work down the backlog. A
baseline captures the current findings; subsequent scans report only what is
new.

#### CI gates

The crate also contains an allowlist and a `[ci]` section:

```toml
[[allowlist]]
rule = "weak-hash/md5"
path = "src/lib.rs"
reason = "Legacy compatibility; tracked for removal in Q2"
ticket = "SEC-123"
expires = "2027-06-30"

[ci]
deny = 0
warn = 5
```

Run the scan without `--no-fail`:

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml
```

The MD5 finding is allowed by policy, so the active counts are one deny and one
warn. The output ends with:

```text
2 finding(s): 1 deny, 1 warn, 0 info; 1 allowed by policy
error: CI gate breached: 1 deny-level finding(s) exceed threshold 0
```

and the exit code is `1`. This is what you want in CI.

#### Baselines

Create a baseline from the current state:

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml \
    --write-baseline examples/ci-tutorial/baseline.txt
```

The file contains one stable fingerprint per finding. Commit it:

```console
git add examples/ci-tutorial/baseline.txt
git commit -m "crypto: add cargo-cryptolint baseline"
```

In CI, fail only on *new* findings by using `new_deny` instead of the total
`deny` threshold:

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml \
    --baseline examples/ci-tutorial/baseline.txt
```

If a developer introduces a new MD5 call, it is not in the baseline and the
build fails. Total `deny`/`warn` thresholds still count baseline findings, so
remove or raise them for brownfield projects and use the `new_*` thresholds for
incremental gating.

#### Key takeaway

Use total `[ci]` thresholds for greenfield projects and `new_*` thresholds with
`--baseline` for brownfield projects. Both keep policy violations from getting
worse.

*Next: [Chapter 17: GitHub Actions example](#chapter-17-github-actions-example).*

---

### Chapter 17: GitHub Actions example

#### Rationale

A policy that only runs locally is easy to ignore. Running the scan in CI on
every pull request makes cryptographic policy as enforceable as a failing unit
test.

#### Minimal workflow

Add `.github/workflows/cryptolint.yml` to your repository:

```yaml
name: cargo-cryptolint

on:
  pull_request:
  push:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Rust
        uses: dtolnay/rust-toolchain@1.100.0

      - name: Install cargo-cryptolint
        run: cargo install cargo-cryptolint

      - name: Run scan
        run: cargo-cryptolint

      - name: Generate SARIF
        if: always()
        run: cargo-cryptolint --format sarif > cargo-cryptolint.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cargo-cryptolint.sarif
          category: cargo-cryptolint
```

#### What it does

- Runs the scan as a PR gate.
- Generates SARIF for GitHub’s Security tab.
- Uploads SARIF even if the scan fails, so reviewers can see the findings
  without pulling the branch locally.

#### Using a baseline in CI

Cache the baseline in the repository and use `--baseline` in the workflow:

```yaml
- name: Run scan
  run: cargo-cryptolint --baseline baseline/cargo-cryptolint.baseline
```

Update the baseline periodically with a dedicated PR that fixes findings and
regenerates the file.

#### Key takeaway

Cryptographic policy should be enforced automatically on every pull request,
just like tests and formatting.

---

*End of Part 3. Next: [Part 4: Customization](part4.md).*

---

