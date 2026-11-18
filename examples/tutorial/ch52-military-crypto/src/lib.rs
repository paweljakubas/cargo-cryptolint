// Chapter 52: Military crypto mistakes.
//
// Defense systems must protect classified and controlled unclassified
// information (CUI). CNSA 2.0, FIPS 140-3, NIST SP 800-171, and DISA STIGs
// all constrain how cryptography is used in tactical and C2 software.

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
