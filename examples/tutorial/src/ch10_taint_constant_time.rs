// Chapter 10: Secret taint and constant-time operations.
//
// This module shows how secrets can leak through formatting and how
// comparing secrets with normal operators creates a timing side-channel.

use subtle::ConstantTimeEq;

pub struct SecretKey(pub [u8; 32]);

// CR014: secret value reaches a formatting macro.
pub fn log_key(key: SecretKey) {
    let _ = format!("{:?}", key);
}

// CR020: non-constant-time comparison of secret material.
pub fn verify_insecure(key: SecretKey, expected: [u8; 32]) -> bool {
    key.0 == expected
}

// Fixed: use a constant-time comparison crate.
pub fn verify_secure(key: SecretKey, expected: [u8; 32]) -> bool {
    key.0.as_slice().ct_eq(&expected).into()
}
