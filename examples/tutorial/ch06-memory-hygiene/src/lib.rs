// Chapter 6: Memory hygiene.
//
// Secrets must not live forever, be left in growable buffers, or cross
// unsafe boundaries without an audit.

pub struct Buffer([u8; 32]);

// CR022: Static/const secret material is never dropped.
pub static API_KEY: &str = "super-secret";

pub fn clear_wrong(mut api_key: Vec<u8>) {
    // CR040: clear() changes length but does NOT wipe allocated capacity.
    api_key.clear();
}

pub fn leak_forever(secret_key: Box<Buffer>) {
    // CR041: Box::leak gives up ownership forever.
    let _ = Box::leak(secret_key);
}

pub fn touch_unsafe(secret_key: Buffer) {
    // CR042: Unsafe block references a secret variable.
    // CR025: Secret-like value is exposed through a raw pointer.
    unsafe {
        let _ = secret_key.0.as_ptr();
    }
}
