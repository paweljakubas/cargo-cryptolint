## Part 8: Space & Aerospace Cryptography

Space systems combine long-lived hardware, high-latency links, and strong
adversaries. The *Spacecraft Hacker's Handbook* and the CCSDS Space Data Link
Security (SDLS) standards show that the most damaging attacks against satellites
often target the cryptography that protects commands, telemetry, firmware
updates, and the boot chain.

This part adds a domain-specific policy and rules for Rust flight software,
ground-segment tooling, and satellite payloads.

### Chapter 48: Space flight crypto mistakes

#### Rationale

Space missions rely on a small set of well-defined protections:

- **Authenticated encryption** for the space link. CCSDS SDLS recommends AES-GCM
  or AES-CTR with a separate MAC (HMAC, CMAC, or GMAC).
- **Unique IVs and nonces** for every frame. A static or all-zero IV collapses
  confidentiality and enables replay.
- **Signed firmware updates**. An over-the-air update without signature
  verification lets an attacker persist on the spacecraft.
- **Verified secure boot**. A bypass in production code breaks the root of trust.

#### Bad code

Open `examples/tutorial/ch48-space-flight-crypto/src/lib.rs`:

```rust
pub struct TelemetryFrame([u8; 16]);

// CR050: AES-CTR without a separate MAC is not SDLS-compliant.
pub fn encrypt_downlink(frame: &TelemetryFrame, key: &[u8], iv: &[u8]) {
    let _ = aes::Aes128Ctr::new_from_slice(key, iv);
}

// CR051: A hardcoded all-zero IV breaks confidentiality and anti-replay.
pub const DOWNLINK_IV: [u8; 12] = [0u8; 12];

// CR052: Over-the-air firmware updates must verify a signature first.
pub fn firmware_update(image: &[u8]) {
    let _ = image.len();
    // write to flash without authentication
}

// CR053: Production code must never provide a secure-boot bypass.
pub fn bypass_secure_boot() {
    // an attacker who reaches this function owns the boot chain
}
```

#### Scan it with the aerospace policy

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch48-space-flight-crypto/Cargo.toml \
  --policy aerospace --no-fail
```

You will see deny-level findings for:

- `space-comm/sdls-weak-aead` (CR050) on `Aes128Ctr::new_from_slice`.
- `space-comm/static-iv` (CR051) on `DOWNLINK_IV`.
- `space-update/unsigned-firmware` (CR052) on `firmware_update`.
- `space-boot/unsafe-secure-boot` (CR053) on `bypass_secure_boot`.

Each finding also carries a SPARTA mapping, for example:

```text
     = refs: CCSDS 355.0-B-2, CWE-329, CWE-323, SPARTA-ST0003
     = sparta: ST0003, ST0006, SV-IT-2
```

#### Fixed code

The corrected crate is `examples/tutorial/ch49-space-flight-assurance`. It uses
AES-256-GCM, a CSPRNG-generated IV, Ed25519 signature verification, and a
production boot chain that never exposes a bypass.

#### Key takeaway

Space crypto failures are not exotic: they are the same confidentiality,
integrity, and authentication mistakes that appear in every domain, but the
consequences are harder to recover from because the hardware is out of reach.
Apply the aerospace policy early in flight-software design.

*Next: [Chapter 49: Space flight assurance](#chapter-49-space-flight-assurance).*

---

### Chapter 49: Space flight assurance

#### Rationale

A clean scan is not enough for aerospace. You also need evidence that the code
follows the right standards and that the policy is enforced in CI.

The `aerospace` policy pack bundles SDLS, IEEE 3536-2026, and SPARTA-aligned
requirements. Use it to:

- Gate pull requests on the space-specific rules.
- Generate audit evidence packages for design reviews.
- Map findings to SPARTA TTPs for threat-informed engineering.

#### Demonstration

Run the assurance crate with the aerospace policy:

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch49-space-flight-assurance/Cargo.toml \
  --policy aerospace --no-fail
```

The scan should report no space-specific findings. You can still inspect the
cryptographic inventory:

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch49-space-flight-assurance/Cargo.toml \
  --inventory --policy aerospace --no-fail
```

This lists the approved primitives (AES-256-GCM, OsRng, Ed25519) and shows that
the crate avoids weak or unauthenticated alternatives.

#### CI gating

Add a project config to keep the crate clean:

```toml
[rules]
"space-comm/sdls-weak-aead" = "deny"
"space-comm/static-iv" = "deny"
"space-update/unsigned-firmware" = "deny"
"space-boot/unsafe-secure-boot" = "deny"

[ci]
deny = 0
warn = 0
```

#### Key takeaway

Treat aerospace cryptography as a policy problem, not just an implementation
problem. Use the `aerospace` policy, map findings to SPARTA, and keep the
evidence package with your mission assurance artifacts.

---

*Back to the [tutorial index](../TUTORIAL.md).*
