// Chapter 32: Verify fixes against a baseline.
//
// Use --write-baseline to capture current fingerprints, fix the issues, then
// run --verify-fixes <BASELINE> to confirm they are gone.

use md5::{Digest, Md5};

pub fn checksum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
