use rsa::RsaPrivateKey;

pub fn unknown_size(bits: usize) {
    let _ = RsaPrivateKey::new(&mut rand::thread_rng(), bits);
}
