// Chapter 50: Automotive crypto mistakes.
//
// Modern vehicles are distributed systems on wheels. ISO/SAE 21434 and UNECE
// R155/R156 require cryptographic protection for OTA updates, in-vehicle
// buses, and ECU keys.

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

pub struct CanBus;
impl CanBus {
    pub fn send_plain(_frame: &CanFrame) {}
}
