pub fn use_crypto() {
    // Hashes
    let _ = sha2::Sha256::new();
    let _ = sha2::Sha512::digest(b"hello");

    // AEAD
    let _ = aes_gcm::Aes256Gcm::new_from_slice(b"key");
    let _ = chacha20poly1305::ChaCha20Poly1305::new_from_slice(b"key");

    // Signature / KEX
    let _ = ed25519_dalek::SigningKey::from_bytes(b"00000000000000000000000000000000");
    let _ = x25519_dalek::PublicKey::from([0u8; 32]);
    let _ = ml_dsa::MlDsa65::new();
    let _ = ml_kem::MlKem1024::new();
    let _ = slh_dsa::SlhDsaSha2_128s::new();

    // KDF / RNG
    let _ = hkdf::Hkdf::<sha2::Sha256>::new(None, b"salt");
    let _ = rand::rngs::OsRng;
}
