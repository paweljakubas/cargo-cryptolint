use md5::{Digest, Md5};

pub fn legacy_hash(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
