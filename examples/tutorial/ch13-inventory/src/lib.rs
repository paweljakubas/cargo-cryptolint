// Chapter 13: Inventory & audit evidence.
//
// This crate uses a handful of cryptographic primitives so the inventory
// output has something interesting to enumerate.

pub fn inventory_demo() {
    let _ = sha2::Sha256::new();
    let _ = aes_gcm::Aes256Gcm::new(&[0u8; 32].into());
    let _ = ed25519_dalek::Ed25519::sign(&[0u8; 32], &[0u8; 32]);
    let _ = k256::Secp256k1::default();
}
