mod common;

use common::{assert_detects, assert_no_fail, human_output};

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn detects_md5_and_fails_by_default() {
    assert_detects(FIXTURE, &["weak-hash/md5"], 3, 0, 0);
}

#[test]
fn no_fail_exits_zero() {
    assert_no_fail(FIXTURE, 3);
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(human_output(FIXTURE));
}
