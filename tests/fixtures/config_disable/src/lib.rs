use md5::{Digest, Md5};
use sha1::{Digest as Sha1Digest, Sha1};

pub fn md5_type(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn md5_openssl(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::md5(), data).unwrap()
}

pub fn sha1_type(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha1_function(data: &[u8]) -> [u8; 20] {
    sha1::digest(data).into()
}

pub fn sha1_openssl(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::sha1(), data).unwrap()
}
