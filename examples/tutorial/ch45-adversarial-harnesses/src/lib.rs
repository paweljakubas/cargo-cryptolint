pub fn encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key.iter().cycle()).map(|(a, b)| a ^ b).collect()
}

pub fn decrypt(ciphertext: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(ciphertext, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = b"secret";
        let data = b"hello world";
        assert_eq!(decrypt(&encrypt(data, key), key), data.to_vec());
    }
}
