use rand::thread_rng;

pub fn imported() {
    let _ = thread_rng();
}

pub fn qualified() {
    let _ = rand::thread_rng();
}

pub fn glob() {
    use rand::*;
    let _ = thread_rng();
}
