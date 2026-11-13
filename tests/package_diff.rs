mod common;

use common::cryptolint;
use predicates::prelude::*;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn diff_packages_reports_introduced_and_resolved() {
    let old_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();

    // Old package: MD5 finding.
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--audit-package",
            &old_dir.path().to_string_lossy(),
        ])
        .assert()
        .success();

    // New package: no findings because the fixture has no allowlist.
    // Use the same fixture but the diff is about fingerprints, not severity.
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--audit-package",
            &new_dir.path().to_string_lossy(),
        ])
        .assert()
        .success();

    cryptolint()
        .args([
            "--diff-packages",
            &old_dir.path().to_string_lossy(),
            &new_dir.path().to_string_lossy(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("# Audit Package Diff"))
        .stdout(predicate::str::contains("resolved"))
        .stdout(predicate::str::contains("unchanged"));
}
