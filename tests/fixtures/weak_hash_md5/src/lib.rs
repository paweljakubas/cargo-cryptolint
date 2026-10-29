use md5::{Digest, Md5};

pub fn with_type(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn with_function(data: &[u8]) -> [u8; 16] {
    md5::compute(data).into()
}

pub fn with_openssl(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::md5(), data).unwrap()
}
