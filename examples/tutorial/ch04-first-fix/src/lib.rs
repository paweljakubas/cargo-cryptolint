// Chapter 4: Your first fix.
//
// This module intentionally contains one bad function and one fixed function.
// The bad function uses thread_rng() for cryptographic material.
// The fixed function uses rand::rngs::OsRng.

use rand::thread_rng;
use rand_core::RngCore;

pub fn bad_generate_iv() -> [u8; 12] {
    let mut buffer = [0u8; 12];
    thread_rng().fill_bytes(&mut buffer);
    buffer
}

pub fn fixed_generate_iv() -> [u8; 12] {
    let mut buffer = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    buffer
}
