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

pub struct Holder {
    pub key: SecretKey,
    pub name: String,
}

impl Holder {
    pub fn leak_secret(&self) {
        println!("{:?}", self.key);
    }

    pub fn safe_name(&self) {
        println!("{}", self.name);
    }
}

pub fn holder_cross(holder: &Holder) {
    holder.leak_secret();
}

pub fn holder_leaks_via_alias(holder: &Holder) {
    let h = holder;
    h.leak_secret();
}

fn leak_holder(holder: Holder) {
    println!("{:?}", holder.key);
}

fn make_holder() -> Holder {
    Holder {
        key: SecretKey([0; 32]),
        name: String::new(),
    }
}

pub fn holder_from_returned_call() {
    leak_holder(make_holder());
}

pub fn holder_from_struct_literal() {
    let h = Holder {
        key: SecretKey([0; 32]),
        name: String::new(),
    };
    leak_holder(h);
}

pub fn field_from_returned_call() {
    println!("{:?}", make_holder().key);
}

fn leak_key(key: SecretKey) {
    println!("{:?}", key);
}

fn take_destructured(Holder { key, .. }: Holder) {
    leak_key(key);
}

pub fn destructured_param_cross_function() {
    take_destructured(make_holder());
}
