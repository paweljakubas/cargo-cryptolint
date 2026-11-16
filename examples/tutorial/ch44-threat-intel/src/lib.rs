pub fn use_rsa() {
    let _ = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 1024);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke() {
        use_rsa();
    }
}
