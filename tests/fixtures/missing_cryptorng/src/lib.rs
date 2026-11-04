use rand::{CryptoRng, Rng, RngCore};

// Should flag: generic RNG without CryptoRng.
pub fn generate_key<R: Rng>(rng: &mut R) -> [u8; 32] {
    let mut out = [0u8; 32];
    rng.fill(&mut out);
    out
}

// Should flag: RngCore without CryptoRng.
pub fn generate_nonce<R: RngCore>(rng: &mut R) -> [u8; 12] {
    let mut out = [0u8; 12];
    rng.fill_bytes(&mut out);
    out
}

// Should flag: bound in where clause.
pub fn derive_secret<R>(rng: &mut R) -> [u8; 16]
where
    R: Rng,
{
    let mut out = [0u8; 16];
    rng.fill(&mut out);
    out
}

// Should not flag: CryptoRng present.
pub fn generate_key_safe<R: Rng + CryptoRng>(rng: &mut R) -> [u8; 32] {
    let mut out = [0u8; 32];
    rng.fill(&mut out);
    out
}

// Should not flag: name does not suggest cryptographic use.
pub fn shuffle_deck<R: Rng>(rng: &mut R, deck: &mut [u8]) {
    for i in (1..deck.len()).rev() {
        let j = rng.gen_range(0..=i);
        deck.swap(i, j);
    }
}

// Should not flag: no generic RNG.
pub fn normal_function(x: i32) -> i32 {
    x * 2
}
