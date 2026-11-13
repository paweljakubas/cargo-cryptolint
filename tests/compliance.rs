mod common;

use common::cryptolint;
use predicates::prelude::*;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn compliance_report_lists_standards() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "compliance",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "# Cryptographic Compliance Matrix",
        ))
        .stdout(predicate::str::contains("NIST-SP-800-131A"))
        .stdout(predicate::str::contains("weak-hash/md5"));
}
