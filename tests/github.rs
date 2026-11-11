mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn github_format_emits_annotations() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "github",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("::error file=src/lib.rs"))
        .stdout(contains("title=weak-hash/md5"));
}
