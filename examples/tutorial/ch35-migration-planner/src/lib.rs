// Chapter 35: Crypto-agility migration planner.
//
// The migration planner consumes the cryptographic inventory and produces a
// prioritized Markdown plan. This crate uses deprecated hashes so the plan has
// items to prioritize.

use md5::{Digest as _, Md5};
use sha1::{Digest as _, Sha1};

pub fn legacy_hash(data: &[u8]) -> Vec<u8> {
    Md5::digest(data).to_vec()
}

pub fn another_legacy_hash(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec()
}
