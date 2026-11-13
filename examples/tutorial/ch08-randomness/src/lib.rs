// Chapter 8: Randomness and nonces.
//
// Cryptography needs a CryptRng and nonces must never repeat.

use rand::thread_rng;
use rand_core::RngCore;

pub fn generate_iv() -> [u8; 12] {
    // CR007: thread_rng is not bound to CryptoRng.
    let mut iv = [0u8; 12];
    thread_rng().fill_bytes(&mut iv);
    iv
}

pub fn next_nonce() -> [u8; 12] {
    // CR009: A hardcoded or counter-based nonce is predictable.
    [0u8; 12]
}
