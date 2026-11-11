mod common;

use common::cryptolint;
use predicates::str::contains;

#[test]
fn show_catalog_groups_by_family() {
    cryptolint()
        .args(["--show-catalog", "--recommendations", "nist-sp-800-131a"])
        .assert()
        .success()
        .stdout(contains("Recommendation catalog: nist-sp-800-131a"))
        .stdout(contains("hash"))
        .stdout(contains("MD5"))
        .stdout(contains("SHA-256"));
}

#[test]
fn show_catalog_uses_default_authority() {
    cryptolint()
        .args(["--show-catalog"])
        .assert()
        .success()
        .stdout(contains("Recommendation catalog: nist-sp-800-131a"));
}
