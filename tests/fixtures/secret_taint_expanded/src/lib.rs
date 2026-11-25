use std::fs::File;
use std::io::Write;

pub struct SecretToken(String);

pub fn leak_to_file(secret: &SecretToken) {
    std::fs::write("/tmp/token", &secret.0).unwrap();
    File::create("/tmp/token2")
        .unwrap()
        .write_all(secret.0.as_bytes())
        .unwrap();
}

pub fn leak_to_network(secret: &SecretToken) {
    let _ = reqwest::post(&secret.0);
    let _ = stream.write(secret.0.as_bytes());
}

pub fn leak_to_env(secret: &SecretToken) {
    unsafe {
        std::env::set_var("SECRET_TOKEN", &secret.0);
    }
}

pub fn leak_via_panic(secret: &SecretToken) {
    panic!("{}", secret.0);
}

pub fn leak_via_expect(secret: &SecretToken) {
    File::open("/tmp/token").expect(&secret.0);
}
