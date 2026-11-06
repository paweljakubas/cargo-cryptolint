use md5::{Digest, Md5};
use sha1::{Digest as Sha1Digest, Sha1};

pub fn suppressed_all(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new(); // cryptolint:ignore
    hasher.update(data);
    hasher.finalize().into()
}

pub fn suppressed_specific(data: &[u8]) -> ([u8; 16], [u8; 20]) {
    let mut md5_hasher = Md5::new(); // cryptolint:ignore weak-hash/md5
    md5_hasher.update(data);
    let mut sha1_hasher = Sha1::new();
    sha1_hasher.update(data);
    (
        md5_hasher.finalize().into(),
        sha1_hasher.finalize().into(),
    )
}

pub fn suppressed_with_justification(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new(); // cryptolint:ignore weak-hash/md5 -- legacy compat
    hasher.update(data);
    hasher.finalize().into()
}

pub fn not_suppressed_md5(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}
