// Chapter 51: Automotive assurance.
//
// Fixed versions of the anti-patterns from Chapter 50. Using the automotive
// policy should produce no automotive-specific findings.

use rand::rngs::OsRng;
use rand_core::RngCore;

pub struct CanFrame([u8; 8]);

// Fixed: verify an ECDSA signature before flashing an ECU image.
pub fn ota_update(image: &[u8], signature: &[u8; 64], public_key: &[u8; 32]) -> bool {
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .and_then(|vk| {
            use p256::ecdsa::signature::Verifier;
            vk.verify(image, &p256::ecdsa::Signature::from_bytes(signature))
        })
        .is_ok()
}

// Fixed: send an authenticated CAN frame with a freshness value and MAC.
pub fn send_engine_rpm(frame: &CanFrame, key: &[u8; 16], freshness: u32) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key).expect("valid key length");
    mac.update(&frame.0);
    mac.update(&freshness.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&result[..16]);
    tag
}

// Fixed: ECU keys are loaded from a secure provisioning service at runtime.
pub fn load_ecu_key(slot: u32) -> Vec<u8> {
    // In production this calls an HSM or secure key manager.
    std::env::var(format!("ECU_KEY_SLOT_{slot}"))
        .expect("ECU key provisioned at manufacturing")
        .into_bytes()
}
