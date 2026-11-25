use context_aware_fixture::production_code;
use rand::Rng;

#[test]
fn test_with_thread_rng() {
    let _ = rand::thread_rng().r#gen::<u64>();
    let _ = production_code();
}
