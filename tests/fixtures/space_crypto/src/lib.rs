// Space crypto fixture.
// Contains the four space-specific anti-patterns.

pub struct TelemetryFrame([u8; 16]);

// CR050: AES-CTR without MAC is not allowed for SDLS space links.
pub fn encrypt_ctr(frame: &TelemetryFrame, key: &[u8], iv: &[u8]) {
    let _ = aes::Aes128Ctr::new_from_slice(key, iv);
}

// CR051: Static all-zero IV.
pub const IV: [u8; 12] = [0u8; 12];
pub static NONCE: [u8; 12] = [0u8; 12];

// CR052: Firmware update without signature verification.
pub fn firmware_update(image: &[u8]) {
    let _ = image.len();
    // flash the image without checking a signature
}

// CR053: Secure boot bypass flag/function.
pub fn disable_secure_boot() {
    // production code must never allow this
}
