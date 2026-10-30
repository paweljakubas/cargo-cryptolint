mod common;

use common::{assert_detects, assert_no_fail, human_output};

const FIXTURE: &str = "tests/fixtures/weak_cipher/Cargo.toml";

#[test]
fn detects_weak_ciphers_and_fails_by_default() {
    assert_detects(FIXTURE, &["weak-cipher/des", "weak-cipher/rc4"], 6, 0, 0);
}

#[test]
fn no_fail_exits_zero() {
    assert_no_fail(FIXTURE, 6);
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(human_output(FIXTURE));
}
