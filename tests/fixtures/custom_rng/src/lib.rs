// References to non-standard/custom RNGs that should be flagged by the linter.

pub fn use_xorshift() -> u64 {
    let rng = prng::Xorshift::new(0x1234_5678);
    rng.next()
}

pub struct CustomRng {
    state: u64,
}

impl CustomRng {
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(1);
        self.state
    }
}

pub fn use_mock_rng() -> u64 {
    let mut rng = tests::MockRng::default();
    rng.next_u64()
}

pub fn use_secure() -> u64 {
    rand::random()
}
