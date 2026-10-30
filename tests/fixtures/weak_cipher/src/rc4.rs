use rc4::{KeyInit, Rc4};

pub fn with_type(key: &[u8]) {
    let _ = Rc4::new_from_slice(key);
}

pub fn with_path(key: &[u8]) {
    let _ = rc4::Rc4::new_from_slice(key);
}

pub fn with_openssl() {
    let _ = openssl::symm::Cipher::rc4();
}
