// Automotive crypto fixture.
// Contains the three automotive-specific anti-patterns.

pub struct CanFrame([u8; 8]);

// CR060: OTA ECU update without signature verification.
pub fn ota_update(image: &[u8]) {
    let _ = image.len();
    // flash the ECU without checking a signature
}

// CR061: Plain, unauthenticated CAN frame transmission.
pub fn send_engine_rpm(frame: &CanFrame) {
    let _ = CanBus::send_plain(frame);
}

// CR062: Hardcoded ECU key.
pub const ECU_KEY: [u8; 16] = [0u8; 16];

pub struct CanBus;
impl CanBus {
    pub fn send_plain(_frame: &CanFrame) {}
}
