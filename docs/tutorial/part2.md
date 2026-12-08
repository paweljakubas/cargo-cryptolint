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

Open `examples/tutorial/ch05-secret-lifecycle/src/lib.rs`:

```rust
// CR010: Debug can leak the key into logs.
// CR011: Clone creates implicit duplicates.
// CR012: Display turns the key into a string.
// CR038: Copy duplicates secret bytes on every assignment.
// CR039: Serialize can write the key to JSON, config files, or logs.
// CR013: No Zeroize or ZeroizeOnDrop means bytes may linger in memory.
#[derive(Debug, Clone, Copy, Display, Serialize)]
pub struct SecretKey { bytes: [u8; 32] }
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/ch05-secret-lifecycle/Cargo.toml --no-fail \
    | grep "secret-lifecycle/"
```

You will see one finding for each risky derive and one for the missing zeroize.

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

Open `examples/tutorial/ch06-memory-hygiene/src/lib.rs`:

```rust
pub struct Buffer([u8; 32]);

pub static API_KEY: &str = "super-secret";

pub fn clear_wrong(mut api_key: Vec<u8>) {
    api_key.clear();
}

pub fn leak_forever(secret_key: Box<Buffer>) {
    let _ = Box::leak(secret_key);
}

pub fn touch_unsafe(secret_key: Buffer) {
    unsafe {
        let _ = secret_key.0.as_ptr();
    }
}
```

#### Findings

```console
cargo-cryptolint --manifest-path examples/tutorial/ch06-memory-hygiene/Cargo.toml --no-fail \
    | grep "memory-hygiene/"
```

- `memory-hygiene/static-secret` (CR022) on `API_KEY`.
- `memory-hygiene/secret-clear-fallacy` (CR040) on `api_key.clear()`.
- `memory-hygiene/secret-leaked` (CR041) on `Box::leak(secret_key)`.
- `memory-hygiene/unsafe-secret-boundary` (CR042) on the unsafe block.
- `memory-hygiene/secret-raw-pointer` (CR025) on `secret_key.0.as_ptr()`.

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

Open `examples/tutorial/ch07-weak-primitives/src/lib.rs`:

```rust
use md5::Md5;
use md5::Digest as _;
use sha1::Sha1;

pub fn checksum(data: &[u8]) -> Vec<u8> {
    // CR001: MD5 is collision-prone.
    let _digest = Md5::digest(data);

    // CR002: SHA-1 is no longer collision-resistant.
    let _digest = Sha1::digest(data);

    data.to_vec()
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/ch07-weak-primitives/Cargo.toml --no-fail \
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

Open `examples/tutorial/ch08-randomness/src/lib.rs`:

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
cargo-cryptolint --manifest-path examples/tutorial/ch08-randomness/Cargo.toml --no-fail \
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

Open `examples/tutorial/ch09-primitive-misuse/src/lib.rs`:

```rust
pub fn encrypt_rsa(plaintext: &[u8], public_key: &rsa::RsaPublicKey) -> Vec<u8> {
    // CR028: RSA-PKCS1v15 is vulnerable to Bleichenbacher attacks.
    public_key.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, plaintext)
}

pub fn sign_message(msg: &[u8], key: &ecdsa::SigningKey<k256::Secp256k1>) -> Vec<u8> {
    // CR031: Deterministic ECDSA leaks the private key if the nonce ever repeats.
    key.sign_digest_with_rng(&mut rand::thread_rng(), sha2::Sha256::digest(msg))
}
```

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/ch09-primitive-misuse/Cargo.toml --no-fail \
    | grep -E "primitive-misuse/|pqc/"
```

You will see `primitive-misuse/rsa-pkcs1v15` (CR028) and
`pqc/classical-algorithm` (CR017) on `Rsa`, `Pkcs1v15`, `Ecdsa`, and
`Secp256k1`.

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

Open `examples/tutorial/ch10-taint/src/lib.rs`:

```rust
#[derive(Zeroize)]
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
cargo-cryptolint --manifest-path examples/tutorial/ch10-taint/Cargo.toml --no-fail \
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

Open `examples/tutorial/ch11-supply-chain/Cargo.toml`:

```toml
[package]
name = "cargo-cryptolint-tutorial-ch11"
version = "0.1.0"
edition = "2024"
license = "MIT OR Apache-2.0"
```

The `repository` field is missing, so the tool reports an SBOM metadata warning.
The crate's `Cargo.lock` also pins the deprecated `md5` crate, which triggers a
supply-chain deprecation warning.

#### Scan it

```console
cargo-cryptolint --manifest-path examples/tutorial/ch11-supply-chain/Cargo.toml --no-fail \
    | grep "supply-chain/"
```

On this mini crate you will see:

- `supply-chain/sbom-metadata` (CR036) because the `repository` field is missing.
- `supply-chain/deprecated-crypto-crate` (CR034) for the pinned `md5` crate.

On a real project with dependencies, you may also see:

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
version = "0.14.0"
edition = "2024"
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

Under the default NIST SP 800-131A catalog, `Rsa`, `Pkcs1v15`, `Ecdsa`, and
`Secp256k1` in the `ch09-primitive-misuse` crate are flagged as
`pqc/classical-algorithm` because they are pre-quantum algorithms, while
`secp256k1` is also reported as transitional by `crypto-catalog/primitive`:

```console
cargo-cryptolint --manifest-path examples/tutorial/ch09-primitive-misuse/Cargo.toml --no-fail \
    | grep -E "pqc/classical-algorithm|crypto-catalog/primitive"
```

#### CNSA 2.0 scan

Run with the CNSA 2.0 authority:

```console
cargo-cryptolint --manifest-path examples/tutorial/ch09-primitive-misuse/Cargo.toml \
    --recommendations cnsa-2.0 --no-fail
```

CNSA 2.0 forbids ECDSA and SHA-256 in addition to pre-quantum curves. In this
mini crate the `crypto-catalog/primitive` finding for `ecdsa::SigningKey` becomes
a **deny**-level finding.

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
cargo-cryptolint --manifest-path examples/tutorial/ch13-inventory/Cargo.toml --inventory --no-fail
```

On this mini crate the inventory looks like:

```text
family     primitive            approval     replacement               location
------------------------------------------------------------------------------------------
aead AES-256-GCM          approved -                         src/lib.rs:8:13
hash SHA-256              approved -                         src/lib.rs:7:13
signature Ed25519              approved -                         src/lib.rs:9:13
signature secp256k1            transitional ECDSA P-256/P-384 or M... src/lib.rs:10:13

total: 4
  aead: 1
  hash: 1
  signature: 2

PQC readiness
  score: 50%
  quantum-safe: 2, vulnerable: 2, unknown: 0
  vulnerable items:
    - Ed25519 (signature) at src/lib.rs:9:13
    - secp256k1 (signature) at src/lib.rs:10:13
```

The summary also includes a PQC readiness score: the percentage of primitives
that are quantum-safe.

#### Audit evidence package

```console
cargo-cryptolint --manifest-path examples/tutorial/ch13-inventory/Cargo.toml \
    --audit-package /tmp/tutorial-audit
```

The package contains:

- `findings.json` / `findings.md` — machine-readable and human-readable findings.
- `summary.md` — counts and recommended actions.
- `inventory.json` / `inventory.csv` — cryptographic inventory.
- `rule-coverage.json` / `catalog.md` — active rules and recommendation authority.
- `dependencies.json` — snapshot of `Cargo.lock`.
- `metadata.json` — tool version, schema, command, git commit, and toolchain.
- `ir-summary.md` — incident-response snapshot.
- `maturity-scorecard.md` — process maturity scorecard.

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
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml --ai-explain --no-fail
```

Get a suggested fix in JSON:

```console
cargo-cryptolint --manifest-path examples/tutorial/ch02-first-scan/Cargo.toml \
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

*End of Part 2. Next: [Part 3: CI & workflow](part3.md).*

---

