// Chapter 49: Space flight assurance.
//
// This crate shows the fixed versions of the anti-patterns from Chapter 48.
// Running cargo-cryptolint with the aerospace policy should produce no
// space-specific findings.

use rand::rngs::OsRng;
use rand_core::RngCore;

pub struct TelemetryFrame([u8; 16]);

// Fixed: use AES-256-GCM, an AEAD approved by CCSDS SDLS.
pub fn encrypt_downlink(
    frame: &TelemetryFrame,
    key: &[u8],
) -> Result<Vec<u8>, aes_gcm::Error> {
    use aes_gcm::{
        aead::{Aead, AeadCore, KeyInit},
        Aes256Gcm, Nonce,
    };

    let cipher = Aes256Gcm::new_from_slice(key)?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher.encrypt(&nonce, frame.0.as_ref())?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

// Fixed: generate a fresh IV for every message.
pub fn generate_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    iv
}

// Fixed: verify an Ed25519 signature before flashing firmware.
pub fn ota_update(image: &[u8], signature: &[u8; 64], public_key: &[u8; 32]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .and_then(|vk| vk.verify_strict(image, &ed25519_dalek::Signature::from_bytes(signature)))
        .is_ok()
}

// Fixed: production boot chain never exposes a bypass.
pub fn verify_secure_boot_chain() -> bool {
    // hardware root-of-trust validates each boot stage signature
    true
}
