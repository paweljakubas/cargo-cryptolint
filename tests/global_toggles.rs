mod common;

use common::cryptolint;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

const SUPPRESSION_FIXTURE: &str = "tests/fixtures/suppression/Cargo.toml";
const ALLOWLIST_FIXTURE: &str = "tests/fixtures/config_allowlist/Cargo.toml";

#[test]
fn show_suppressed_adds_suppressed_to_main_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            SUPPRESSION_FIXTURE,
            "--show-suppressed",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("5 finding(s): 5 deny, 0 warn, 0 info"))
        .stdout(contains("Suppressed by inline annotation").not());
}

#[test]
fn show_allowed_adds_allowed_to_main_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            ALLOWLIST_FIXTURE,
            "--show-allowed",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("2 finding(s): 0 deny, 2 warn, 0 info"))
        .stdout(contains("Allowed by policy").not());
}

#[test]
fn ignore_suppressions_treats_all_findings_as_active() {
    cryptolint()
        .args([
            "--manifest-path",
            SUPPRESSION_FIXTURE,
            "--ignore-suppressions",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("5 finding(s): 5 deny, 0 warn, 0 info"))
        .stdout(contains("Suppressed by inline annotation").not());
}
