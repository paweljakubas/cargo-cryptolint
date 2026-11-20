pub struct SecretKey([u8; 32]);

pub fn cross_function_exposure(key: SecretKey) {
    helper(key);
}

fn helper(key: SecretKey) {
    println!("{:?}", key);
}

pub fn indirect_exposure(key: SecretKey) {
    middle(key);
}

fn middle(key: SecretKey) {
    helper(key);
}

pub fn safe_pass(key: SecretKey) -> Vec<u8> {
    key.0.to_vec()
}

impl SecretKey {
    pub fn leak(&self) {
        println!("{:?}", self);
    }
}

pub fn method_cross(key: &SecretKey) {
    key.leak();
}
