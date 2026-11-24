// Dummy path-only references to AES-CBC cipher types; the rule is triggered
// by path names, so real dependencies are not required.

pub fn encrypt_with_cbc(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let _cipher = aes::Aes128Cbc::new_from_slices(key, iv);
    plaintext.to_vec()
}

pub fn encrypt_with_cbc_256(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let _cipher = aes::Aes256Cbc::new_from_slices(key, iv);
    plaintext.to_vec()
}

pub fn use_safe_aead(plaintext: &[u8], _key: &[u8], _nonce: &[u8]) -> Vec<u8> {
    plaintext.to_vec()
}
