// Calls that select a small RSA public exponent should be flagged.

pub fn generate_small_exp() {
    let _ = rsa::RsaPrivateKey::new_with_exp(2048, &num_bigint::BigUint::from(3u32));
}

pub fn generate_openssl_small_exp() {
    let _ = openssl::rsa::Rsa::generate_with_e(2048, 3).unwrap();
}

pub fn generate_safe_exp() {
    let _ = rsa::RsaPrivateKey::new_with_exp(2048, &num_bigint::BigUint::from(65537u32));
}
