#[derive(Debug)]
pub struct SecretKey {
    bytes: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct PrivateKey {
    bytes: [u8; 32],
}

#[derive(Debug)]
pub struct UserPassword {
    hash: [u8; 32],
}

#[derive(Debug)]
pub struct PublicKey {
    bytes: [u8; 32],
}

#[derive(Clone)]
pub struct AnotherSecretKey {
    bytes: [u8; 32],
}

pub struct PlainSecret {
    bytes: [u8; 32],
}
