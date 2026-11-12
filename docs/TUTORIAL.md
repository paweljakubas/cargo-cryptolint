# cargo-cryptolint Tutorial

This tutorial walks you through `cargo-cryptolint` from the very first scan up to
advanced features such as CI gating, audit packages, and AI-assisted remediation.

Every section has **real code** in `examples/tutorial/src/`. Run the commands
yourself; the findings are intentional.

---

## 0. Before you start

Install the tool from the repository root:

```bash
cargo install --path .
```

All tutorial commands assume you are in the repository root and use the example
crate:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail
```

> `--no-fail` keeps the exit code 0 even when deny-level rules are triggered.
> Remove it in CI so the build fails on cryptographic violations.

---

## 1. Your first scan: weak hashes

Open `examples/tutorial/src/step01_weak_hash.rs`.

```rust
pub fn checksum(data: &[u8]) -> Vec<u8> {
    // CR001: MD5 is collision-prone and must not be used for signatures.
    let _digest = md5::compute(data);

    // CR002: SHA-1 is no longer considered collision-resistant.
    let _digest = sha1::Sha1::digest(data);

    data.to_vec()
}
```

Run:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail
```

You will see `error[weak-hash/md5]` (CR001) and `error[weak-hash/sha1]` (CR002).
Both are **deny** by default because they are forbidden by NIST SP 800-131A.

**Fix:** replace MD5 and SHA-1 with SHA-256 or SHA-3 for integrity, and use an
HMAC or a signature algorithm when authenticity matters.

---

## 2. Secret lifecycle: how secret types are declared

Open `examples/tutorial/src/step02_secret_lifecycle.rs`.

```rust
// CR010: Debug can leak the key into logs.
#[derive(Debug)]
pub struct SecretKey { bytes: [u8; 32] }

// CR011: Clone creates implicit duplicates.
#[derive(Clone)]
pub struct PrivateKey { bytes: [u8; 32] }

// CR012: Display turns the key into a string.
#[derive(Display)]
pub struct UserPassword { hash: [u8; 32] }

// CR038: Copy duplicates secret bytes on every assignment.
#[derive(Copy)]
pub struct SeedPhrase { words: [u8; 32] }

// CR039: Serialize can write the key to JSON, config files, or logs.
#[derive(Serialize)]
pub struct ApiKeySecret { key: [u8; 32] }

// CR013: No Zeroize or ZeroizeOnDrop means bytes may linger in memory.
pub struct Mnemonic { words: [u8; 32] }
```

A good secret type should:

- **Not** derive `Debug`, `Display`, `Clone`, `Copy`, or `Serialize`.
- **Derive** `Zeroize` or `ZeroizeOnDrop` (from the `zeroize` crate).
- Provide a redacted `Debug` only if logging is needed.

Run the scan again and look for the `secret-lifecycle/*` findings.

---

## 3. Memory hygiene: where secrets live

Open `examples/tutorial/src/step03_memory_hygiene.rs`.

```rust
pub static API_KEY: &str = "super-secret";

pub fn clear_wrong(mut api_key: Vec<u8>, mut password: String) {
    api_key.clear();
    api_key.shrink_to_fit();
    api_key.resize(0, 0);
    api_key.truncate(0);
    password.clear();
}

pub fn leak_forever(secret_key: Box<SecretKey>) {
    let _ = Box::leak(secret_key);
}

pub fn touch_unsafe(secret_key: SecretKey) {
    unsafe {
        let _ = secret_key.0.as_ptr();
    }
}
```

Findings:

- `memory-hygiene/static-secret` (CR022): `static API_KEY` lives forever.
- `memory-hygiene/secret-clear-fallacy` (CR040): `clear()`, `shrink_to_fit()`,
  `resize(0, …)`, and `truncate(0)` only change the logical length; the
  underlying allocation still contains secret bytes.
- `memory-hygiene/secret-leaked` (CR041): `Box::leak` gives up ownership forever.
- `memory-hygiene/unsafe-secret-boundary` (CR042): the unsafe block touches a
  secret variable.

**Fix:** use fixed-size arrays or a specialized secret container such as
`secrecy::SecretVec` or `zeroize::Zeroizing`, and wipe memory with
`zeroize::Zeroize` rather than `clear()`.

---

## 4. Randomness and nonces

Open `examples/tutorial/src/step04_randomness.rs`.

```rust
pub fn generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    thread_rng().fill_bytes(&mut iv);
    iv
}

pub fn next_nonce() -> [u8; 12] {
    [0u8; 12]
}
```

Findings:

- `rng-misuse/thread-rng` (CR007, **deny**): `thread_rng` is not fork-safe.
- `rng-misuse/predictable-nonce` (CR009): a constant all-zero nonce is
  predictable.

**Fix:** use `rand::rngs::OsRng` or another fork-aware CSPRNG, and generate
nonces randomly (or use a unique counter with a per-key base).

---

## 5. Primitive misuse

Open `examples/tutorial/src/step05_primitive_misuse.rs`.

```rust
pub fn encrypt_rsa(plaintext: &[u8], public_key: &rsa::RsaPublicKey) -> Vec<u8> {
    public_key.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, plaintext)
}
```

Findings include:

- `primitive-misuse/rsa-pkcs1v15` (CR028): vulnerable to Bleichenbacher
  padding-oracle attacks.
- `pqc/classical-algorithm` (CR017): classical ECDSA/RSA may need a PQC
  migration plan.

**Fix:** use RSA-OAEP for encryption and RSA-PSS for signatures; track PQC
migration in your roadmap.

---

## 6. JSON output and short IDs

Human output is great for reading; JSON output is great for scripts and CI.

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --format json --no-fail > report.json
```

Each finding has:

- `rule_id` and `short_id` (e.g. `CR040`).
- `severity`, `confidence`, `message`, `attack`, `help`, `references`.
- `location`, `snippet`, and a stable `fingerprint`.

Try filtering by short ID:

```bash
jq '.findings[] | select(.short_id == "CR040")' report.json
```

---

## 7. Use a policy profile

`cargo-cryptolint` ships with built-in policy profiles. Apply one before your
project config:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --policy nist --no-fail
```

Policies tune severities and add authority-specific expectations (NIST, NSA
CNSA, ANSSI, PCI-DSS, etc.).

List available authorities:

```bash
cargo-cryptolint --list-catalogs
```

---

## 8. Supply-chain checks

Some rules inspect `Cargo.lock` rather than source code:

- `supply-chain/vulnerable-crypto-crate` (CR033).
- `supply-chain/deprecated-crypto-crate` (CR034).
- `supply-chain/unmaintained-crypto-dependency` (CR035).
- `supply-chain/sbom-metadata` (CR036): checks `Cargo.toml` metadata.

Because the tutorial crate has almost no dependencies, CR036 fires but the
others do not. In a real project, keep `Cargo.lock` committed and run:

```bash
cargo-cryptolint --manifest-path /path/to/Cargo.toml
```

---

## 9. CI gating with a config file

Create `cargo-cryptolint.toml` in your project root:

```toml
[ci]
deny = 0
warn = 10

[rules]
"secret-lifecycle/insecure-debug" = "deny"
"memory-hygiene/secret-clear-fallacy" = "deny"
```

Run:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml
```

If the number of deny or warn findings exceeds the gate, the command exits
non-zero and prints the reason.

For incremental gating, add a baseline:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --write-baseline baseline.txt
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --baseline baseline.txt
```

Only **new** findings break the build.

---

## 10. Audit evidence package

Generate a complete audit package for security reviewers:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --audit-package /tmp/tutorial-audit
```

The package contains:

- `findings.json` — full machine-readable report.
- `summary.md` — human-readable summary.
- `inventory.json` — cryptographic inventory.
- `rule-coverage.json` — which rules were active.
- `fingerprints.txt` — stable fingerprints for baselining.

---

## 11. AI-assisted remediation (optional)

If you have an OpenAI or Ollama endpoint configured, you can ask the tool to
explain and suggest fixes:

```bash
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --explain --no-fail
```

Findings will include an `ai-explanation` and an `ai-fix` block. Treat these as
a starting point, not a replacement for cryptographic review.

---

## 12. Suppressing false positives

If a finding is acceptable, suppress it inline with a justification:

```rust
#[allow(cryptolint::secret-lifecycle/insecure-debug)]
// This Debug is redacted in the actual implementation.
pub struct PublicToken;
```

Use sparingly; every suppression should link to a ticket or a documented
exception.

---

## Next steps

- Read the full rule catalog in `docs/RULES.md` (if available) or run
  `cargo-cryptolint --help`.
- Explore the test fixtures in `tests/fixtures/` for more examples.
- Adapt the tutorial crate into your own project and fix the findings one by
  one.

Happy secure coding!
