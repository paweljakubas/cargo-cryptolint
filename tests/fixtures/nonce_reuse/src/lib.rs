pub struct Aead;

impl Aead {
    pub fn encrypt(&self, _key: &[u8], nonce: &[u8], _pt: &[u8]) -> Vec<u8> {
        nonce.to_vec()
    }
}

pub fn reuse_nonce() {
    let aead = Aead;
    let nonce = [0u8; 12];
    let _ = aead.encrypt(&[], &nonce, b"hello");
    let _ = aead.encrypt(&[], &nonce, b"world");
}
