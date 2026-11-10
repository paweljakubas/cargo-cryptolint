mod common;

use common::cryptolint;
use predicates::str::contains;

const CONFIG: &str = "tests/fixtures/rule_params/import_blocklist.toml";

#[test]
fn flags_banned_md5_import() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/weak_hash_md5/Cargo.toml",
            "--config",
            CONFIG,
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("warning[import-blocklist/md5]"))
        .stdout(contains("Importing the md5 crate is banned"))
        .stdout(contains("1 finding(s): 0 deny, 1 warn, 0 info"));
}

#[test]
fn flags_banned_sha1_import_as_deny() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/weak_hash_sha1/Cargo.toml",
            "--config",
            CONFIG,
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[import-blocklist/sha1]"))
        .stdout(contains("Importing the sha1 crate is banned"))
        .stdout(contains("1 finding(s): 1 deny, 0 warn, 0 info"));
}
