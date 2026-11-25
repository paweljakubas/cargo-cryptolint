use rand::Rng;

pub fn production_code() -> u64 {
    rand::thread_rng().r#gen()
}
