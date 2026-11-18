// Chapter 48: Space flight cryptography.
//
// Space data links have a dedicated security standard: CCSDS Space Data Link
// Security (SDLS). This crate shows the most common crypto mistakes Rust
// flight software can make when handling spacecraft communications, firmware
// updates, and boot integrity.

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
