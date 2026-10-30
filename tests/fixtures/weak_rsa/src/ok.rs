use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

pub fn ok_imported() {
    let _ = RsaPrivateKey::new(&mut OsRng, 4096);
}

pub fn openssl_ok() {
    let _ = openssl::rsa::Rsa::generate(4096);
}
