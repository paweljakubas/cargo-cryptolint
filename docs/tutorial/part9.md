## Part 9: Automotive & Military Cryptography

Different domains reuse the same cryptographic primitives, but each has its own
attack surface and compliance vocabulary. This part adds domain-specific policies
and rules for road vehicles and defense systems.

### Chapter 50: Automotive crypto mistakes

#### Rationale

Connected vehicles are targets for remote attacks. ISO/SAE 21434 and UNECE
R155/R156 require:

- **Signed OTA updates** so safety-relevant ECUs cannot be reflashed by an
  attacker.
- **Authenticated CAN traffic** (SecOC, CANsec) so injected bus frames cannot
  manipulate actuators.
- **Provisioned, not hardcoded, ECU keys** so a single firmware dump does not
  compromise the fleet.

#### Bad code

Open `examples/tutorial/ch50-automotive-crypto/src/lib.rs`:

```rust
pub struct CanFrame([u8; 8]);

// CR060: ECU update without signature verification.
pub fn ota_update(image: &[u8]) {
    let _ = image.len();
    // flash the ECU without authentication
}

// CR061: Plain CAN frame transmission.
pub fn send_engine_rpm(frame: &CanFrame) {
    let _ = CanBus::send_plain(frame);
}

// CR062: Hardcoded ECU key.
pub const ECU_KEY: [u8; 16] = [0u8; 16];
```

#### Scan it with the automotive policy

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch50-automotive-crypto/Cargo.toml \
  --policy automotive --no-fail
```

You will see deny-level findings for:

- `auto-ota/unsigned-update` (CR060)
- `auto-comm/plain-can-frame` (CR061)
- `auto-key/hardcoded-ecu-key` (CR062)

#### Fixed code

The corrected crate is `examples/tutorial/ch51-automotive-assurance`. It uses
ECDSA signature verification, HMAC-SHA-256 CAN-frame tags, and runtime key
provisioning.

#### Key takeaway

Automotive crypto failures scale across a fleet. A single hardcoded key or
unsigned update path can affect every vehicle that shares the same software.

*Next: [Chapter 51: Automotive assurance](#chapter-51-automotive-assurance).*

---

### Chapter 51: Automotive assurance

#### Rationale

A clean scan is only the start. ISO/SAE 21434 also expects evidence that the
right controls are in place and tested.

#### Demonstration

Run the assurance crate with the automotive policy:

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch51-automotive-assurance/Cargo.toml \
  --policy automotive --no-fail
```

No automotive-specific findings should appear. You can export an audit evidence
package for an assessor:

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch51-automotive-assurance/Cargo.toml \
  --policy automotive \
  --audit-package ./auto-audit-evidence
```

#### CI gating

```toml
[rules]
"auto-ota/unsigned-update" = "deny"
"auto-comm/plain-can-frame" = "deny"
"auto-key/hardcoded-ecu-key" = "deny"

[ci]
deny = 0
warn = 0
```

#### Key takeaway

Automotive security is a supply-chain and lifecycle problem. Gate every ECU
flash and bus message with cryptography and keep the evidence.

*Next: [Chapter 52: Military crypto mistakes](#chapter-52-military-crypto-mistakes).*

---

### Chapter 52: Military crypto mistakes

#### Rationale

Defense systems face sophisticated adversaries and must comply with CNSA 2.0,
FIPS 140-3, NIST SP 800-171/172, DISA STIGs, and CMMC. Key concerns include:

- **Signed field loads** for tactical software updates.
- **Measured boot and attestation** to detect unauthorized boot images.
- **Key escrow and recovery** so encrypted mission data is not lost.

#### Bad code

Open `examples/tutorial/ch52-military-crypto/src/lib.rs`:

```rust
// CR070: Field load without signature verification.
pub fn field_load(image: &[u8]) {
    let _ = image.len();
    // deploy to tactical system without authentication
}

// CR071: Boot chain that disables attestation.
pub fn disable_attestation() {
    // never allowed in production tactical devices
}

// CR072: Key generation without escrow/backup mention.
pub fn generate_tactical_key() -> [u8; 32] {
    [0u8; 32]
}
```

#### Scan it with the military policy

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch52-military-crypto/Cargo.toml \
  --policy military --no-fail
```

You will see findings for:

- `mil-update/unsigned-field-load` (CR070)
- `mil-boot/unmeasured-boot` (CR071)
- `mil-key/missing-key-escrow` (CR072)

#### Fixed code

The corrected crate is `examples/tutorial/ch53-military-assurance`. It uses
Ed25519 field-load signatures, TPM-style measured boot, and explicit key backup
and recovery calls.

#### Key takeaway

Military systems must protect confidentiality, integrity, and availability under
adversarial conditions. Crypto policy is a mission-assurance requirement, not an
afterthought.

*Next: [Chapter 53: Military assurance](#chapter-53-military-assurance).*

---

### Chapter 53: Military assurance

#### Rationale

Compliance with defense standards requires more than strong algorithms. It
requires traceability: every field load, boot stage, and key-management step must
be verifiable.

#### Demonstration

Run the assurance crate with the military policy:

```console
cargo-cryptolint \
  --manifest-path examples/tutorial/ch53-military-assurance/Cargo.toml \
  --policy military --no-fail
```

No military-specific findings should appear.

#### CI gating

```toml
[rules]
"mil-update/unsigned-field-load" = "deny"
"mil-boot/unmeasured-boot" = "deny"
"mil-key/missing-key-escrow" = "warn"

[ci]
deny = 0
warn = 0
```

#### Key takeaway

Defense crypto is about trust and recoverability. Sign everything that moves,
measure everything that boots, and never leave key recovery to chance.

---

*Back to the [tutorial index](../TUTORIAL.md).*
