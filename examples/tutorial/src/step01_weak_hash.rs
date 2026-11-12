// Step 1: Weak hashes.
//
// cargo-cryptolint flags calls to deprecated or broken hash functions.

pub fn checksum(data: &[u8]) -> Vec<u8> {
    // CR001: MD5 is collision-prone and must not be used for signatures.
    let _digest = md5::compute(data);

    // CR002: SHA-1 is no longer considered collision-resistant.
    let _digest = sha1::Sha1::digest(data);

    data.to_vec()
}
