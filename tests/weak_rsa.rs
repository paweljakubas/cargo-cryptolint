mod common;

use common::{assert_detects, assert_no_fail, human_output};

const FIXTURE: &str = "tests/fixtures/weak_rsa/Cargo.toml";

#[test]
fn detects_small_rsa_keys_and_fails_by_default() {
    assert_detects(FIXTURE, &["weak-rsa/key-size"], 3, 1, 0);
}

#[test]
fn no_fail_exits_zero() {
    assert_no_fail(FIXTURE, 4);
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(human_output(FIXTURE));
}
