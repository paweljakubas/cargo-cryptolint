pub fn legacy_hash(data: &[u8]) -> [u8; 16] {
    *md5::compute(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke() {
        let _ = legacy_hash(b"demo");
    }
}
