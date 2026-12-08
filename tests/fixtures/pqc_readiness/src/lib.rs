pub fn use_rsa() {
    let _ = Rsa::generate(2048);
}

pub fn use_rsa_private_key() {
    let _ = RsaPrivateKey::new();
}

pub fn use_rsa_pkcs1v15() {
    let _ = Pkcs1v15::new();
}

pub fn use_rsa_oaep() {
    let _ = Oaep::new();
}

pub fn use_rsa_pss() {
    let _ = Pss::new();
}

pub fn use_dsa() {
    let _ = Dsa::new();
}

pub fn use_elgamal() {
    let _ = ElGamal::new();
}

pub fn use_ecdsa() {
    let _ = Ecdsa::new();
}

pub fn use_ed25519() {
    let _ = Ed25519::new();
}

pub fn use_ed25519_dalek() {
    let _ = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]);
}

pub fn use_ed448() {
    let _ = Ed448::new();
}

pub fn use_p256() {
    let _ = NistP256::default();
}

pub fn use_p256_crate() {
    let _ = p256::SecretKey::random();
}

pub fn use_x25519() {
    let _ = X25519::default();
}

pub fn use_x25519_dalek() {
    let _ = x25519_dalek::PublicKey::from([0u8; 32]);
}

pub fn use_x448() {
    let _ = X448::new();
}

pub fn use_post_quantum() {
    // Placeholder for ML-KEM / ML-DSA usage.
    let _ = MlKem::default();
}

pub fn use_broken_pqc() {
    let _ = Sike::new();
    let _ = Rainbow::new();
    let _ = GeMSS::new();
}

pub fn use_stateful_hash() {
    let _ = Xmss::new();
    let _ = Lms::new();
}

pub fn use_pairing_crypto() {
    let _ = Bls12_381::default();
    let _ = Bn254::default();
    let _ = Kzg::default();
    let _ = Groth16::default();
}

pub fn not_pairing_status() {
    let _ = PairingFailed;
}

pub fn not_pairing_flag(pairing_only: bool) -> bool {
    pairing_only
}

pub fn use_groth16_prover_crate() {
    let _ = groth16_prover::prove();
}

pub fn not_bls_constant() {
    let _ = BLS12_381_R_MINUS_1_LE;
}
