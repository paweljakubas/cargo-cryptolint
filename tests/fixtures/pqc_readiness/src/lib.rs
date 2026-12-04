pub fn use_rsa() {
    let _ = Rsa::generate(2048);
}

pub fn use_ecdsa() {
    let _ = Ecdsa::new();
}

pub fn use_ed25519() {
    let _ = Ed25519::new();
}

pub fn use_p256() {
    let _ = NistP256::default();
}

pub fn use_x25519() {
    let _ = X25519::default();
}

pub fn use_post_quantum() {
    // Placeholder for ML-KEM / ML-DSA usage.
    let _ = MlKem::default();
}

pub fn use_pairing_crypto() {
    let _ = Bls12_381::default();
    let _ = Bn254::default();
    let _ = Kzg::default();
    let _ = Groth16::default();
}
