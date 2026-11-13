// Chapter 2: Install and first scan.
//
// This small crate produces a friendly baseline scan with a couple of
// representative findings.

use md5::Md5;
use md5::Digest as _;
use rand::thread_rng;
use rand_core::RngCore;

pub fn checksum(data: &[u8]) -> Vec<u8> {
    // A weak hash that cargo-cryptolint flags immediately.
    let _digest = Md5::digest(data);
    data.to_vec()
}

pub fn generate_iv() -> [u8; 12] {
    // A non-fork-safe RNG used for cryptographic material.
    let mut buffer = [0u8; 12];
    thread_rng().fill_bytes(&mut buffer);
    buffer
}
