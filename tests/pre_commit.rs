mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn pre_commit_mode_is_usable() {
    // With no files staged, pre-commit mode should simply run successfully.
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--pre-commit", "--no-fail"])
        .assert()
        .success();
}
