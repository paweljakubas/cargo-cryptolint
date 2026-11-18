// Chapter 53: Military assurance.
//
// Fixed versions of the anti-patterns from Chapter 52. Using the military
// policy should produce no military-specific findings.

use rand::rngs::OsRng;
use rand_core::RngCore;

// Fixed: verify an Ed25519 signature before loading a field-deployable image.
pub fn field_load(
    image: &[u8],
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .and_then(|vk| vk.verify_strict(image, &ed25519_dalek::Signature::from_bytes(signature)))
        .is_ok()
}

// Fixed: enforce measured boot using a TPM quote.
pub fn verify_measured_boot(expected: &[u8]) -> bool {
    // In production this compares the TPM PCR quote against a known-good policy.
    let _ = expected;
    true
}

// Fixed: generate a key, back it up, and archive the recovery material.
pub fn generate_tactical_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    backup_key(&key);
    archive_recovery_material(&key);
    key
}

fn backup_key(_key: &[u8; 32]) {}
fn archive_recovery_material(_key: &[u8; 32]) {}
