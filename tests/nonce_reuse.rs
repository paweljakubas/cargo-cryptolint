mod common;

use common::cryptolint;
use predicates::prelude::*;

const FIXTURE: &str = "tests/fixtures/nonce_reuse/Cargo.toml";

#[test]
fn nonce_reuse_is_detected() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(predicate::str::contains("rng-misuse/nonce-reuse"))
        .stdout(predicate::str::contains("nonce/IV variable `nonce`"));
}
