use rsa::RsaPrivateKey;

pub fn small_imported() {
    let _ = RsaPrivateKey::new(&mut rand::thread_rng(), 1024);
}

pub fn small_qualified() {
    let _ = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 512);
}

pub fn openssl_small() {
    let _ = openssl::rsa::Rsa::generate(1024);
}
