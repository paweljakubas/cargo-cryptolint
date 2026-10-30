use sha1::{Digest, Sha1};

pub fn with_type(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn with_function(data: &[u8]) -> [u8; 20] {
    sha1::digest(data).into()
}

pub fn with_openssl(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::sha1(), data).unwrap()
}
