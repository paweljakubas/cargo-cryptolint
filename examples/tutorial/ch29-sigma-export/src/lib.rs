// Chapter 29: Sigma rule export.
//
// Findings can be exported as Sigma rules for SIEMs. This crate contains two
// weak-hash findings so the Sigma output contains multiple rules.

use md5::{Digest, Md5};
use sha1::Sha1;

pub fn md5_sum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

pub fn sha1_sum(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}
