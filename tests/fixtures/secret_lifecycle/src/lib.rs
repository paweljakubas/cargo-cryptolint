use zeroize::Zeroize;

#[derive(Debug)]
pub struct SecretKey {
    bytes: [u8; 32],
}

#[derive(Clone)]
pub struct PrivateKey {
    bytes: [u8; 32],
}

#[derive(Display)]
pub struct UserPassword {
    hash: [u8; 32],
}

#[derive(Zeroize)]
pub struct SafeSecret {
    bytes: [u8; 32],
}

#[derive(Debug, Clone, Display, Zeroize)]
pub struct FullyAnnotatedSecret {
    bytes: [u8; 32],
}

#[derive(Debug)]
pub struct PublicKey {
    bytes: [u8; 32],
}

#[derive(Debug)]
pub struct MissingZeroizeSecret {
    bytes: [u8; 32],
}

#[derive(Copy)]
pub struct SeedPhrase {
    words: [u8; 32],
}

#[derive(Serialize)]
pub struct ApiKeySecret {
    key: [u8; 32],
}
