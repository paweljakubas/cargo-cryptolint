use std::mem::ManuallyDrop;

pub struct SecretKey([u8; 32]);

// Static-secret cases (CR022)
pub static API_KEY: &str = "super-secret";
pub const PASSWORD: &[u8] = b"hunter2";
pub static SEED: [u8; 32] = [0u8; 32];
pub static TOKEN: &str = "eyJ0oken";

// Non-secret statics (should NOT be flagged)
pub const VERSION: &str = "1.0.0";
pub static COUNTER: usize = 0;

pub fn forget_secret(secret: SecretKey) {
    std::mem::forget(secret);
}

pub fn manually_drop_secret(secret: SecretKey) {
    let _ = ManuallyDrop::new(secret);
}

pub fn core_forget_secret(secret: SecretKey) {
    core::mem::forget(secret);
}

pub fn secret_to_vec(secret: &[u8]) {
    let _ = secret.to_vec();
}

pub fn secret_to_string(secret: &str) {
    let _ = secret.to_string();
}

pub fn secret_into_bytes(secret: &[u8]) {
    let _ = secret.into_bytes();
}

pub fn secret_vec_from(secret: &[u8]) {
    let _ = Vec::from(secret);
}

pub fn secret_string_from(secret: &str) {
    let _ = String::from(secret);
}

pub fn secret_raw_pointer(secret: &mut SecretKey) {
    let _ = secret.as_ptr();
    let _ = secret.as_mut_ptr();
}

pub fn secret_from_raw_parts(secret: &[u8]) {
    let _ = std::slice::from_raw_parts(secret.as_ptr(), secret.len());
}

pub fn manual_zeroize(secret: &mut [u8]) {
    unsafe {
        std::ptr::write_bytes(secret.as_mut_ptr(), 0, secret.len());
    }
}

pub fn clear_secret_vec(mut api_key: Vec<u8>) {
    api_key.clear();
    api_key.shrink_to_fit();
    api_key.resize(0, 0);
    api_key.truncate(0);
}

pub fn clear_secret_string(mut password: String) {
    password.clear();
}

pub fn leak_secret(secret: Box<SecretKey>) {
    let _ = Box::leak(secret);
}

pub fn leak_secret_into_raw(secret: Box<SecretKey>) {
    let _ = Box::into_raw(secret);
}

pub fn unsafe_with_secret(secret: SecretKey) {
    unsafe {
        let _ = secret.0.as_ptr();
    }
}
