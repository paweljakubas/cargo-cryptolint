pub fn bad_local() -> [u8; 12] {
    let nonce = [0u8; 12];
    nonce
}

pub fn bad_copy_from_slice() -> [u8; 12] {
    let mut nonce = [1u8; 12];
    nonce.copy_from_slice(&[0u8; 12]);
    nonce
}

pub fn bad_fill() -> [u8; 16] {
    let mut iv = [1u8; 16];
    iv.fill(0);
    iv
}

pub fn bad_assign() -> [u8; 12] {
    let mut nonce = [1u8; 12];
    nonce = [0; 12];
    nonce
}

pub fn ok_nonce() -> [u8; 12] {
    // Placeholder: in real code this would be filled by a CSPRNG.
    let nonce = [1u8; 12];
    nonce
}

pub fn ok_counter() -> [u8; 12] {
    let mut nonce = [1u8; 12];
    nonce[11] = 0;
    nonce
}
