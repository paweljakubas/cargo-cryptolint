// Chapter 30: Blue-team report.
//
// The blue-team report groups findings by MITRE technique and adds detection
// recommendations. This crate gives the report something to group.

use md5::{Digest, Md5};

pub fn checksum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
