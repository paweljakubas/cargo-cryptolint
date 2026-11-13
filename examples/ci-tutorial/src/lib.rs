// CI tutorial crate: a small project with intentional findings to demonstrate
// configuration, CI gates, and baselines.

use md5::Md5;
use md5::Digest as _;

pub fn checksum(data: &[u8]) -> Vec<u8> {
    // weak-hash/md5: intentionally bad for demonstration.
    let _ = Md5::digest(data);
    data.to_vec()
}

pub fn zero_iv_fixture() -> [u8; 12] {
    [0u8; 12] // cryptolint:ignore rng-misuse/predictable-nonce -- test fixture uses a zero IV intentionally
}

#[cfg(test)]
mod tests {
    use rand::thread_rng;
    use rand_core::RngCore;

    #[test]
    fn generate_iv() {
        let mut iv = [0u8; 12];
        thread_rng().fill_bytes(&mut iv);
        assert_ne!(iv, [0u8; 12]);
    }
}
