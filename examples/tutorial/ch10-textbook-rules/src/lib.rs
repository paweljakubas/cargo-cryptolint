// Chapter 10: Cryptographic textbook guidance in practice.
//
// Each function demonstrates a primitive-misuse rule introduced in Part 10.

pub fn encrypt_cbc(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    // warning: primitive-misuse/aes-cbc
    let _cipher = aes::Aes128Cbc::new_from_slices(key, iv);
    plaintext.to_vec()
}

pub fn bad_rng() -> u64 {
    // warning: primitive-misuse/custom-rng
    let rng = prng::Xorshift::new(0x1234_5678);
    rng.next()
}

pub fn small_rsa_exponent() {
    // warning: primitive-misuse/small-rsa-exponent
    let _ = rsa::RsaPrivateKey::new_with_exp(2048, &num_bigint::BigUint::from(3u32));
}

pub fn non_approved_curve() {
    // warning: primitive-misuse/non-approved-ec-curve
    let _ = k256::Secp256k1::default();
}
