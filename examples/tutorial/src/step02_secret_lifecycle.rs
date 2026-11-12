// Step 2: Secret lifecycle.
//
// Secret types should not be easy to log, print, copy, or serialize.
// They should also be zeroized on drop.

// CR010: Debug can leak the key into logs.
#[derive(Debug)]
pub struct SecretKey {
    bytes: [u8; 32],
}

// CR011: Clone creates implicit duplicates.
#[derive(Clone)]
pub struct PrivateKey {
    bytes: [u8; 32],
}

// CR012: Display turns the key into a string.
#[derive(Display)]
pub struct UserPassword {
    hash: [u8; 32],
}

// CR038: Copy duplicates secret bytes on every assignment.
#[derive(Copy)]
pub struct SeedPhrase {
    words: [u8; 32],
}

// CR039: Serialize can write the key to JSON, config files, or logs.
#[derive(Serialize)]
pub struct ApiKeySecret {
    key: [u8; 32],
}

// CR013: No Zeroize or ZeroizeOnDrop means bytes may linger in memory.
pub struct Mnemonic {
    words: [u8; 32],
}
