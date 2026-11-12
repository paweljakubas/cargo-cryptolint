// Step 3: Memory hygiene.
//
// Secrets must not live forever, be left in growable buffers, or cross
// unsafe boundaries without an audit.

pub struct SecretKey([u8; 32]);

// CR022: Static/const secret material is never dropped.
pub static API_KEY: &str = "super-secret";

pub fn clear_wrong(mut api_key: Vec<u8>, mut password: String) {
    // CR040: clear() changes length but does NOT wipe allocated capacity.
    api_key.clear();
    api_key.shrink_to_fit();
    api_key.resize(0, 0);
    api_key.truncate(0);
    password.clear();
}

pub fn leak_forever(secret_key: Box<SecretKey>) {
    // CR041: Box::leak gives up ownership forever.
    let _ = Box::leak(secret_key);
}

pub fn touch_unsafe(secret_key: SecretKey) {
    // CR042: Unsafe block references a secret variable.
    unsafe {
        let _ = secret_key.0.as_ptr();
    }
}
