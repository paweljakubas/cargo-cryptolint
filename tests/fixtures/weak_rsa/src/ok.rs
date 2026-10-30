use rsa::RsaPrivateKey;

pub fn ok_imported() {
    let _ = RsaPrivateKey::new(&mut rand::thread_rng(), 4096);
}

pub fn openssl_ok() {
    let _ = openssl::rsa::Rsa::generate(4096);
}
