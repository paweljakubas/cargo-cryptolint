use des::cipher::KeyInit;
use des::Des;

pub fn with_type(key: &[u8]) {
    let _ = Des::new_from_slice(key);
}

pub fn with_path(key: &[u8]) {
    let _ = des::Des::new_from_slice(key);
}

pub fn with_openssl() {
    let _ = openssl::symm::Cipher::des_cbc();
}
