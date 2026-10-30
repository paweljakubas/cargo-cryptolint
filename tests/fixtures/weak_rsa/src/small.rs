use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

pub fn small_imported() {
    let _ = RsaPrivateKey::new(&mut OsRng, 1024);
}

pub fn small_qualified() {
    let _ = rsa::RsaPrivateKey::new(&mut OsRng, 512);
}

pub fn openssl_small() {
    let _ = openssl::rsa::Rsa::generate(1024);
}
