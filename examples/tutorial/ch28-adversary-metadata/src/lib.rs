// Chapter 28: Adversary metadata on findings.
//
// Every finding now carries adversary-context fields: an exploit scenario,
// MITRE ATT&CK techniques, a CVSS v4.0 vector, and blue-team and SDLC
// recommendations. This small crate demonstrates the output on a single MD5
// finding.

use md5::{Digest, Md5};

pub fn checksum(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}
