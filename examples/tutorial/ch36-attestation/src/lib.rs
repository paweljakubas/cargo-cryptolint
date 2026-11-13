// Chapter 36: Attestation report.
//
// The attestation report produces a one-page Markdown summary suitable for
// sign-off. This crate includes a finding so the report shows a fail state.

use md5::{Digest, Md5};

pub fn checksum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
