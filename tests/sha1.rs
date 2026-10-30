mod common;

use common::{assert_detects, assert_no_fail, human_output};

const FIXTURE: &str = "tests/fixtures/weak_hash_sha1/Cargo.toml";

#[test]
fn detects_sha1_and_fails_by_default() {
    assert_detects(FIXTURE, &["weak-hash/sha1"], 3, 0, 0);
}

#[test]
fn no_fail_exits_zero() {
    assert_no_fail(FIXTURE, 3);
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(human_output(FIXTURE));
}
