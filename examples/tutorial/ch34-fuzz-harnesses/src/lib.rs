// Chapter 34: Fuzz and proptest harness generation.
//
// cargo-cryptolint can generate cargo-fuzz and proptest stubs for functions
// named encrypt*, decrypt*, sign*, verify*, or parse*. This crate provides
// such functions to demonstrate the generator.

pub fn encrypt(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    data.iter().zip(key.iter().cycle()).map(|(a, b)| a ^ b).collect()
}

pub fn decrypt(ciphertext: &[u8], key: &[u8; 32]) -> Vec<u8> {
    encrypt(ciphertext, key)
}

pub fn parse_header(input: &[u8]) -> Option<u8> {
    input.first().copied()
}
