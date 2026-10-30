use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

pub fn unknown_size(bits: usize) {
    let _ = RsaPrivateKey::new(&mut OsRng, bits);
}
