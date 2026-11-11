pub struct Plaintext([u8; 16]);

// AES-ECB (CR027)
pub fn encrypt_ecb(data: &Plaintext) {
    let _ = aes::Aes128Ecb::new_from_slice(b"key");
}

// RSA PKCS#1 v1.5 (CR028)
pub fn sign_pkcs1v15(data: &[u8]) {
    let _ = rsa::Pkcs1v15Sign::new_unprefixed();
}

// HMAC-MD5 (CR029)
pub type HmacMd5 = hmac::Hmac<md5::Md5>;

pub fn mac_md5(key: &[u8], data: &[u8]) {
    let _ = hmac::Hmac::<md5::Md5>::new_from_slice(key);
}

// Static nonce/IV (CR030)
pub const IV: [u8; 12] = [0u8; 12];
pub static NONCE: [u8; 12] = [1u8; 12];
pub const INITIALIZATION_VECTOR: [u8; 16] = [2u8; 16];

// Deterministic ECDSA (CR031)
pub fn sign_deterministic(digest: &[u8]) {
    let _ = signing_key.sign_prehash_deterministic(digest);
}

// Weak KDF params (CR032)
pub fn weak_argon2() {
    let _ = argon2::Params::new(1, 32, 1, None).unwrap();
}

pub fn weak_scrypt() {
    let _ = scrypt::Params::new(1, 1, 1).unwrap();
}
