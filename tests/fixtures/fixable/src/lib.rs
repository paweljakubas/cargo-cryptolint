use rand::{thread_rng, Rng};

pub fn weak_rng() -> u64 {
    thread_rng().gen()
}

pub fn weak_rsa() {
    let _ = rsa::RsaPrivateKey::new(&mut thread_rng(), 1024);
}
