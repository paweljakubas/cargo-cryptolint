// Chapter 7: Weak primitives.
//
// cargo-cryptolint flags calls to deprecated or broken hash functions.

use md5::Md5;
use md5::Digest as _;
use sha1::Sha1;

pub fn checksum(data: &[u8]) -> Vec<u8> {
    // CR001: MD5 is collision-prone and must not be used for signatures.
    let _digest = Md5::digest(data);

    // CR002: SHA-1 is no longer considered collision-resistant.
    let _digest = Sha1::digest(data);

    data.to_vec()
}
