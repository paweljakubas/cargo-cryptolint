// Chapter 9: Primitive misuse.
//
// Even strong algorithms become weak when used incorrectly.

pub fn encrypt_rsa(plaintext: &[u8], public_key: &rsa::RsaPublicKey) -> Vec<u8> {
    // CR028: RSA-PKCS1v15 is vulnerable to Bleichenbacher attacks.
    public_key.encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, plaintext)
}

pub fn sign_message(msg: &[u8], key: &ecdsa::SigningKey<k256::Secp256k1>) -> Vec<u8> {
    // CR031: Deterministic ECDSA leaks the private key if the nonce ever repeats.
    key.sign_digest_with_rng(&mut rand::thread_rng(), sha2::Sha256::digest(msg))
}
