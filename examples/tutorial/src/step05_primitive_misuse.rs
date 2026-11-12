// Step 5: Primitive misuse.
//
// Even strong algorithms become weak when used incorrectly.

pub fn encrypt_aes_ecb(plaintext: &[u8], key: &[u8]) -> Vec<u8> {
    // CR027: AES-ECB leaks patterns in the plaintext.
    aes::Aes128::new_from_slice(key)
        .unwrap()
        .encrypt_block(plaintext.into())
}

pub fn encrypt_rsa(plaintext: &[u8], public_key: &rsa::RsaPublicKey) -> Vec<u8> {
    // CR028: RSA-PKCS1v15 is vulnerable to padding oracle attacks.
    public_key.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, plaintext)
}

pub fn sign_message(msg: &[u8], key: &ecdsa::SigningKey<k256::Secp256k1>) -> Vec<u8> {
    // CR031: Deterministic ECDSA leaks the private key if the nonce ever repeats.
    key.sign_digest_with_rng(&mut rand::thread_rng(), sha2::Sha256::digest(msg))
}
