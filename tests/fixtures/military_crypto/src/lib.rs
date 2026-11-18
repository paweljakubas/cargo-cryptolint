// Military crypto fixture.
// Contains the three military-specific anti-patterns.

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
