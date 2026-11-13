# cargo-cryptolint Tutorial

A step-by-step guide to using `cargo-cryptolint` on real Rust projects.

**Parts**

1. [Quick shallow dive](#part-1-quick-shallow-dive) — install, run, and fix your first finding.
2. [Deep dive](#part-2-deep-dive) — hands-on examples for every major feature.
3. [CI & workflow](#part-3-ci--workflow) — make the tool part of daily development.
4. [Customization](#part-4-customization) — adapt rules and catalogs to your organization.
5. [Audit hardening](#part-5-audit-hardening) — make audit evidence reproducible, comparable, and reviewer-friendly.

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

---

### Chapter 3: Output vocabulary

#### Rationale

Security tools are noisy if you do not understand their language. Learning the
output format once lets you triage findings quickly and write precise allowlists
or suppressions.

#### A sample finding

```text
error[rng-misuse/thread-rng]: thread_rng is not suitable for keys or nonces
  --> src/step04_randomness.rs:11:5
   |
11 |     thread_rng().fill_bytes(&mut iv);
   |     ^^^^^^^^^^^^
   |
   = attack: ThreadRng is a CSPRNG, but it is not fork-safe; its state may be
             duplicated across process forks or VM snapshots, breaking
             uniqueness assumptions for keys and nonces.
   = help: Use rand::rngs::OsRng or another fork-aware CSPRNG for
           cryptographic keys and nonces.
   = refs: Rust rand book: CSPRNGs, CWE-338
   = cwe: CWE-338
   = confidence: high
   = short id: CR007
   = fingerprint: blake3:b3fbff4edb410dbb363b43d9dff18f92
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
  "location": { "path": "src/step04_randomness.rs", "line": 11, "column": 5 },
  "snippet": "thread_rng().fill_bytes(&mut iv);",
  "fingerprint": "blake3:b3fbff4edb410dbb363b43d9dff18f92"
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

Open `examples/tutorial/src/ch04_first_fix.rs`:

```rust
pub fn bad_generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    iv
}
```

`thread_rng()` is a fast, cryptographically secure random number generator, but
it is **not fork-safe**. If the process forks or is snapshotted, the RNG state
can be duplicated, producing the same "random" values in two places. For
cryptographic keys and nonces, that breaks uniqueness assumptions.

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep "ch04_first_fix.rs"
```

You will see `error[rng-misuse/thread-rng]` on `bad_generate_iv`.

#### Fixed code

The same file contains the corrected version:

```rust
pub fn fixed_generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    iv
}
```

`OsRng` reads from the operating system's entropy source. It is slower than
`thread_rng()`, but it is fork-safe and the right choice for keys and nonces.

#### Re-scan

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep "ch04_first_fix.rs"
```

Only `bad_generate_iv` is reported. `fixed_generate_iv` is clean.

#### What about exit codes?

Run without `--no-fail`:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml
echo $?   # prints 1 because deny-level findings exist
```

In CI you omit `--no-fail` so the build fails on policy violations.

#### Key takeaway

Most findings are mechanical: replace `thread_rng()` with `OsRng`, replace MD5
with SHA-256, remove `Debug` from a secret type. The tool points to the exact
line; you apply the known-good pattern.

---

*End of Part 1. Next: [Part 2: Deep dive](#part-2-deep-dive).*

---

## Part 2: Deep dive

### Chapter 5: Secret lifecycle

#### Rationale

A secret key is not a normal value. If you can print it, clone it, copy it, or
serialize it, you can leak it accidentally. Most leaks happen not through
sophisticated attacks but through:

- A `println!("{:?}", key)` in a debug log.
- A `#[derive(Serialize)]` that writes the key to JSON.
- A `Clone` that duplicates the key into a long-lived buffer.
- A missing `Zeroize` that leaves the key in freed memory.

`cargo-cryptolint` checks the *shape* of secret types: how they are declared,
not just how they are used.

#### Bad code

Open `examples/tutorial/src/step02_secret_lifecycle.rs`:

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

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep "secret-lifecycle/"
```

You will see one or more findings for every struct above.

#### Fixed code

A good secret type:

- Does **not** derive `Debug`, `Display`, `Clone`, `Copy`, or `Serialize`.
- Derives `Zeroize` or `ZeroizeOnDrop` from the `zeroize` crate.
- Provides a redacted `Debug` implementation only if logging is needed.

```rust
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey { bytes: [u8; 32] }

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey").field("bytes", &"[REDACTED]").finish()
    }
}
```

#### The `zeroize` crate

`zeroize` overwrites memory when a value is dropped. `ZeroizeOnDrop` does this
automatically. Without it, Rust drops the value but the bytes may remain in
freed memory until the allocator reuses them. An attacker with a memory dump or
a long-lived process can read them.

#### Key takeaway

Treat secret types like hazardous material: limit how they can be duplicated,
printed, or serialized, and make sure they are wiped on drop.

*Next: [Chapter 6: Memory hygiene](#chapter-6-memory-hygiene).*

---

### Chapter 6: Memory hygiene

#### Rationale

Even a perfectly declared secret type can leak if it is stored or cleared
incorrectly. Rust’s ownership model prevents use-after-free and data races, but
it does **not** guarantee that secret bytes are erased from memory when you are
done with them. Several common patterns keep secrets alive longer than you
expect:

- **Static or const secrets** live for the entire process lifetime.
- **`Vec::clear()` / `String::clear()`** change the logical length but do not
  wipe the underlying allocation.
- **`Box::leak`** gives up ownership forever; the secret can never be zeroized.
- **Unsafe blocks** can copy or expose secret bytes without Rust’s safety
  checks.

#### Bad code

Open `examples/tutorial/src/step03_memory_hygiene.rs`:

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

#### Findings

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep "memory-hygiene/"
```

- `memory-hygiene/static-secret` (CR022) on `API_KEY`.
- `memory-hygiene/secret-clear-fallacy` (CR040) on every `clear`-like call.
- `memory-hygiene/secret-leaked` (CR041) on `Box::leak(secret_key)`.
- `memory-hygiene/unsafe-secret-boundary` (CR042) on the unsafe block.

#### Fixed code

```rust
use zeroize::Zeroizing;

pub fn load_api_key() -> Zeroizing<Vec<u8>> {
    // Load from environment or secrets manager at runtime.
    Zeroizing::new(std::env::var("API_KEY").unwrap().into_bytes())
}

pub fn clear_ok(mut key: Zeroizing<Vec<u8>>) {
    // Zeroizing wipes the allocation on drop.
    drop(key);
}
```

For `Box::leak`, the fix is never to leak secret containers. For unsafe blocks,
minimize them and audit every secret access for copies, transmutes, or FFI
leaks.

#### Key takeaway

Secret bytes need explicit wiping. Do not rely on `clear()`, `shrink_to_fit()`,
or normal `Drop`; use `zeroize` or a specialized secret container.

*Next: [Chapter 7: Weak primitives](#chapter-7-weak-primitives).*

---

### Chapter 7: Weak primitives

#### Rationale

Cryptography ages badly. Algorithms that were standard a decade ago are now
broken or deprecated:

- **MD5** and **SHA-1** are vulnerable to practical collision attacks.
- **DES** has a 56-bit effective key and can be brute-forced in hours.
- **RC4** has statistical biases that leak plaintext.
- **RSA < 2048 bits** no longer provides adequate security margin.
- **Deprecated curves** such as `secp192r1` or `secp224r1` are below modern
  strength estimates.

Standards bodies have published transition deadlines. NIST SP 800-131A, for
example, disallows MD5, SHA-1, DES, and RC4 for most purposes and requires
RSA ≥ 2048 bits.

#### Bad code

Open `examples/tutorial/src/step01_weak_hash.rs`:

```rust
pub fn checksum(data: &[u8]) -> Vec<u8> {
    // CR001: MD5 is collision-prone.
    let _digest = md5::compute(data);

    // CR002: SHA-1 is no longer collision-resistant.
    let _digest = sha1::Sha1::digest(data);

    data.to_vec()
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep -E "weak-hash/|weak-cipher/|weak-rsa/|weak-curve/"
```

Both `weak-hash/md5` (CR001) and `weak-hash/sha1` (CR002) are deny-level.

#### Fixed code

For integrity, use SHA-256 or SHA-3. For authentication, use an HMAC or a
signature algorithm, not a raw hash.

```rust
use sha2::{Sha256, Digest};

pub fn checksum(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
```

For symmetric encryption, use an AEAD such as AES-256-GCM or ChaCha20-Poly1305.
For RSA, use at least 2048 bits (3072 recommended for long-term data) and
OAEP/PSS padding.

#### Key takeaway

Do not choose cryptographic primitives by habit. Follow current standards, and
let the tool flag the ones you missed.

*Next: [Chapter 8: Randomness and nonces](#chapter-8-randomness-and-nonces).*

---

### Chapter 8: Randomness and nonces

#### Rationale

Many cryptographic failures come down to bad randomness or reused nonces:

- **Predictable keys** let an attacker decrypt traffic generated by the victim.
- **Repeated nonces** in AES-GCM or ChaCha20-Poly1305 destroy confidentiality
  and authentication.
- **`thread_rng()`** is fast and cryptographically secure, but it is **not
  fork-safe**. A forked process can inherit the same RNG state and produce
  identical keys.

For cryptographic material, use a **fork-aware CSPRNG** such as `rand::rngs::OsRng`.

#### Bad code

Open `examples/tutorial/src/step04_randomness.rs`:

```rust
use rand::thread_rng;
use rand_core::RngCore;

pub fn generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    thread_rng().fill_bytes(&mut iv);
    iv
}

pub fn next_nonce() -> [u8; 12] {
    // CR009: A constant nonce is predictable and will repeat.
    [0u8; 12]
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep -E "rng-misuse/"
```

You will see:

- `rng-misuse/thread-rng` (CR007) on `thread_rng().fill_bytes(...)`.
- `rng-misuse/predictable-nonce` (CR009) on `[0u8; 12]` assigned to `iv`.

#### Fixed code

```rust
use rand::rngs::OsRng;
use rand_core::RngCore;

pub fn generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    iv
}
```

For protocols that need deterministic but unique nonces, use a counter combined
with a unique per-key or per-session base value. Never use an all-zero nonce.

#### `CryptoRng` bounds

If you write a generic helper, bound the RNG with `CryptoRng`:

```rust
use rand::{CryptoRng, RngCore};

pub fn generate_key<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
    let mut key = [0u8; 32];
    rng.fill_bytes(&mut key);
    key
}
```

`cargo-cryptolint` flags generic parameters that are only `RngCore` and not
`CryptoRng` via `rng-misuse/missing-cryptorng-bound` (CR008).

#### Key takeaway

Keys and nonces need unpredictable, fork-safe randomness. Use `OsRng`, and
bound generic RNGs with `CryptoRng`.

*Next: [Chapter 9: Primitive misuse](#chapter-9-primitive-misuse).*

---

### Chapter 9: Primitive misuse

#### Rationale

A strong algorithm becomes weak when used incorrectly. Some classic mistakes:

- **AES-ECB** encrypts identical blocks to identical ciphertext, leaking
  patterns.
- **RSA-PKCS1v15** is vulnerable to Bleichenbacher padding-oracle attacks.
- **Static or reused nonces** break AEAD security.
- **Deterministic ECDSA** leaks the private key if the nonce ever repeats.

Knowing the algorithm name is not enough; you must use the correct mode and
parameters.

#### Bad code

Open `examples/tutorial/src/step05_primitive_misuse.rs`:

```rust
pub fn encrypt_rsa(plaintext: &[u8], public_key: &rsa::RsaPublicKey) -> Vec<u8> {
    // CR028: RSA-PKCS1v15 is vulnerable to Bleichenbacher attacks.
    public_key.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, plaintext)
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep -E "primitive-misuse/|pqc/"
```

You will see `primitive-misuse/rsa-pkcs1v15` (CR028) and
`pqc/classical-algorithm` (CR017) on `Secp256k1`.

#### Fixed code

Use RSA-OAEP for encryption and RSA-PSS for signatures:

```rust
use rsa::{Oaep, RsaPublicKey};
use sha2::Sha256;

pub fn encrypt_rsa(plaintext: &[u8], public_key: &RsaPublicKey) -> Vec<u8> {
    let padding = Oaep::new::<Sha256>();
    public_key.encrypt(&mut rand::rngs::OsRng, padding, plaintext)
}
```

For symmetric encryption, use an AEAD:

```rust
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, KeyInit, OsRng};

pub fn encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let key = Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(nonce);
    cipher.encrypt(nonce, plaintext).unwrap()
}
```

#### Key takeaway

The algorithm is only half the story. Mode, padding, nonce handling, and key
size matter just as much.

*Next: [Chapter 10: Secret taint & constant-time](#chapter-10-secret-taint--constant-time).*

---

### Chapter 10: Secret taint & constant-time

#### Rationale

Secrets do not only leak through explicit serialization. They can flow into
logs, error messages, network requests, or assertions via variables that
originated from a secret type. This is **taint analysis**: tracking where
secret-typed values end up.

A separate but related problem is **constant-time operations**. When you compare
a secret with `==` or branch on a secret byte, the CPU may take different
amounts of time depending on the value. An attacker measuring that timing can
learn information about the secret.

#### Bad code

Open `examples/tutorial/src/ch10_taint_constant_time.rs`:

```rust
pub struct SecretKey(pub [u8; 32]);

// CR014: secret value reaches a formatting macro.
pub fn log_key(key: SecretKey) {
    let _ = format!("{:?}", key);
}

// CR020: non-constant-time comparison of secret material.
pub fn verify_insecure(key: SecretKey, expected: [u8; 32]) -> bool {
    key.0 == expected
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep -E "secret-lifecycle/taint-exposure|secret-lifecycle/constant-time"
```

#### Fixed code

Do not pass secrets to formatting or logging macros. For comparisons, use a
constant-time crate such as `subtle`:

```rust
use subtle::ConstantTimeEq;

pub fn verify_secure(key: SecretKey, expected: [u8; 32]) -> bool {
    key.0.as_slice().ct_eq(&expected).into()
}
```

`ct_eq` performs the same number of operations regardless of where the bytes
differ, so no timing information leaks.

#### Key takeaway

Track secret values through your code like hazardous material, and never
compare secrets with normal equality operators.

*Next: [Chapter 11: Supply-chain & SBOM](#chapter-11-supply-chain--sbom).*

---

### Chapter 11: Supply-chain & SBOM

#### Rationale

Your source code is only one attack surface. The crates you depend on can bring
in vulnerable, deprecated, or unmaintained cryptography. `cargo-cryptolint`
reads `Cargo.lock` and checks it against a small built-in advisory list. It also
verifies that `Cargo.toml` contains the metadata an SBOM generator needs:
`license` (or `license-file`) and `repository`.

#### Bad metadata

Open `examples/tutorial/Cargo.toml`:

```toml
[package]
name = "cargo-cryptolint-tutorial"
version = "0.11.0"
edition = "2021"
license = "MIT OR Apache-2.0"
```

The `repository` field is missing, so the tool reports:

```text
warning[supply-chain/sbom-metadata]: Cargo.toml is missing SBOM-relevant metadata: repository
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep "supply-chain/"
```

On the tutorial crate you will see only the SBOM metadata warning. On a real
project with dependencies, you may also see:

- `supply-chain/vulnerable-crypto-crate` (CR033) for crates with known
  advisories.
- `supply-chain/deprecated-crypto-crate` (CR034) for crates that are officially
  deprecated.
- `supply-chain/unmaintained-crypto-dependency` (CR035) for crates with no
  recent maintenance.

#### Fixed metadata

```toml
[package]
name = "cargo-cryptolint-tutorial"
version = "0.11.0"
edition = "2021"
license = "MIT OR Apache-2.0"
repository = "https://github.com/your-org/your-repo"
```

#### Fixing vulnerable dependencies

When `supply-chain/vulnerable-crypto-crate` fires, upgrade to the patched
version listed in the finding. If no patch exists, consider replacing the crate
or adding a documented allowlist entry.

#### Key takeaway

Cryptography leaks through dependencies too. Keep `Cargo.lock` committed and
keep package metadata complete so SBOM and audit tools can trace your supply
chain.

*Next: [Chapter 12: Crypto catalog & authorities](#chapter-12-crypto-catalog--authorities).*

---

### Chapter 12: Crypto catalog & authorities

#### Rationale

Different environments have different cryptographic requirements. A payment
processor may need PCI-DSS. A defense contractor may need CNSA 2.0. A European
healthcare system may need BSI TR-02102-2. Instead of hard-coding these rules,
`cargo-cryptolint` loads a **recommendation catalog** that maps primitives to
`approved`, `transitional`, or `forbidden`.

The `crypto-catalog/primitive` rule uses this catalog to flag disallowed
primitives. The same code can produce different findings under different
authorities.

#### Default scan

Under the default NIST SP 800-131A catalog, `secp256k1` is flagged as
`pqc/classical-algorithm` because it is a pre-quantum elliptic-curve algorithm:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --no-fail \
    | grep -E "pqc/classical-algorithm|crypto-catalog/primitive"
```

#### CNSA 2.0 scan

Run with the CNSA 2.0 authority:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --recommendations cnsa-2.0 --no-fail
```

CNSA 2.0 forbids SHA-256 and Ed25519 in addition to pre-quantum curves. In the
tutorial crate this turns `crypto-catalog/primitive` findings into
**deny**-level findings.

#### Built-in authorities

| Authority | Best for |
|-----------|----------|
| `nist-sp-800-131a` | General US government and enterprise compliance. |
| `cnsa-2.0` | NSA / defense customers requiring PQC transition. |
| `bsi` | German / EU public sector and regulated industries. |
| `anssi` | French national security and critical infrastructure. |
| `pci-dss-v4` | Payment card industry compliance. |
| `mozilla-modern` | Browser-facing TLS configurations. |
| `asd` | Australian Signals Directorate guidance. |

#### Custom catalog

You can also provide your own catalog with `--recommendations-file` (covered in
Part 4).

#### Key takeaway

Cryptographic policy is context-dependent. Choose the authority that matches
your compliance requirements, and let the catalog tell you which primitives are
allowed.

*Next: [Chapter 13: Inventory & audit evidence](#chapter-13-inventory--audit-evidence).*

---

### Chapter 13: Inventory & audit evidence

#### Rationale

Before you can migrate away from weak cryptography, you need to know what you
have. `cargo-cryptolint` can enumerate every cryptographic primitive it finds in
your code, classify each as approved/transitional/forbidden under your chosen
authority, and compute a **PQC readiness score**.

For auditors and release reviews, `--audit-package` bundles the findings,
inventory, rule coverage, and a human-readable summary into a single directory.

#### Inventory

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --inventory --no-fail
```

On a real project this produces a table such as:

```text
Family    Name         Approval      Quantum safety
hash      SHA-256      approved      quantum_safe
hash      BLAKE2b      approved      quantum_safe
signature Ed25519      transitional  quantum_vulnerable
signature Secp256k1    forbidden     quantum_vulnerable
cipher    AES-256-GCM  approved      quantum_safe
```

The summary also includes a PQC readiness score: the percentage of primitives
that are quantum-safe.

#### Audit evidence package

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --audit-package /tmp/tutorial-audit
```

The package contains:

- `findings.json` — full machine-readable report.
- `summary.md` — human-readable summary with counts and recommended actions.
- `inventory.json` — cryptographic inventory.
- `rule-coverage.json` — which rules were active.
- `fingerprints.txt` — stable fingerprints for baselining.

This is useful for security reviews, compliance evidence, and release sign-offs.

#### Key takeaway

You cannot migrate what you cannot inventory. Use `--inventory` to plan
migration and `--audit-package` to document the state for reviewers.

*Next: [Chapter 14: AI-assisted remediation](#chapter-14-ai-assisted-remediation).*

---

### Chapter 14: AI-assisted remediation

#### Rationale

Some findings require judgment, but many are repetitive: "replace MD5 with
SHA-256", "use OsRng here", "remove `Debug` from this secret type". An AI
assistant can speed up triage by suggesting fixes and explaining the attack in
plain language. It is a **productivity aid**, not a replacement for a security
review.

#### Configuration

By default the tool talks to a local Ollama endpoint, so no cloud API key is
required unless you opt in:

```toml
[ai]
provider = "ollama"
model = "codellama"
base_url = "http://localhost:11434/v1"
```

For an OpenAI-compatible endpoint:

```toml
[ai]
provider = "openai"
model = "gpt-4o-mini"
base_url = "https://api.openai.com/v1"
api_key = "$OPENAI_API_KEY"
```

#### Usage

Explain a finding:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml --ai-explain --no-fail
```

Get a suggested fix in JSON:

```console
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --ai-fix --format json --no-fail
```

The output includes `ai_explanation` and `ai_fix` fields. The tool retries on
network errors and rejects empty responses so a fallback provider can take
over.

#### Important caveat

Always review AI-generated fixes. Cryptography is subtle; an AI can produce
syntactically correct but insecure code. Treat the suggestion as a starting
point, commit it only after human review, and add tests.

#### Key takeaway

Use AI to accelerate routine fixes and educate developers, but never let it
override policy decisions without review.

---

*End of Part 2. Next: [Part 3: CI & workflow](#part-3-ci--workflow).*

---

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

With the `[ci]` section added to `examples/ci-tutorial/cargo-cryptolint.toml`:

```toml
[ci]
deny = 0
warn = 5
```

Run the scan without `--no-fail`:

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml
```

The output ends with:

```text
error: CI gate breached: 2 deny-level finding(s) exceed threshold 0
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

In CI, fail only on *new* findings:

```console
cargo-cryptolint --manifest-path examples/ci-tutorial/Cargo.toml \
    --baseline examples/ci-tutorial/baseline.txt
```

If a developer introduces a new MD5 call, it is not in the baseline and the
build fails. Existing findings are ignored until they are fixed and removed
from the baseline.

#### Key takeaway

Use `[ci]` thresholds for greenfield projects and `--baseline` for brownfield
projects. Both keep policy violations from getting worse.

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
        uses: dtolnay/rust-toolchain@stable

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

*End of Part 3. Next: [Part 4: Customization](#part-4-customization).*

---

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
cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml \
    --recommendations-file examples/custom-catalog/catalog.toml --no-fail
```

The `crypto-catalog/primitive` rule now uses your custom authority. In the
tutorial crate, `Secp256k1` becomes a deny-level finding, and the help text
points to `ML-DSA`.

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

Both require a reason and an expiry so exceptions do not live forever.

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

Every exception needs a reason, a ticket, and an expiry. If you cannot justify
it, fix it.

---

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
  "tool_version": "0.11.0",
  "schema_version": "0.11.0",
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
| unchanged | 1 |

## Unchanged findings

- `blake3:...` — MD5 is cryptographically broken (`weak-hash/md5`)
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
| NIST-SP-800-131A | fail | 1 |
| RFC-6151 | fail | 1 |
| CWE-327 | fail | 1 |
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

Generate an audit package for the tutorial project:

```console
cargo run --bin cargo-cryptolint -- --manifest-path examples/tutorial/Cargo.toml \
  --no-fail --audit-package /tmp/tutorial-audit
```

Inspect the supply-chain snapshot:

```console
cat /tmp/tutorial-audit/dependencies.json
```

You will see an array of packages:

```json
[
  {
    "name": "aes",
    "version": "0.8.4"
  },
  ...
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
```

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

For a concise reference, see the [README](README.md). For the complete rule set
and configuration options, see the source code and the JSON schema in
[`schemas/cargo-cryptolint-report-0.11.0.json`](schemas/cargo-cryptolint-report-0.11.0.json).

Happy secure coding!
