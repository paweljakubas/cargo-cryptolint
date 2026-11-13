// Chapter 33: IR summary and maturity card in audit package.
//
// Audit packages now include an incident-response snapshot and a maturity
// scorecard. This crate provides a finding so the IR summary has content.

use md5::{Digest, Md5};

pub fn checksum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
