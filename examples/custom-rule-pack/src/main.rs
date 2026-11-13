pub fn checksum(data: &[u8]) -> Vec<u8> {
    // This line is matched by the custom rule pack.
    legacy_crypto::hash(data)
}

fn main() {
    let _ = checksum(b"hello");
}
