mod common;

use common::cryptolint;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/inventory/Cargo.toml";

#[test]
fn nist_default_does_not_flag_catalog_primitives() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("crypto-catalog/primitive").not());
}

#[test]
fn cnsa_flags_transitional_primitives() {
    let assert = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--recommendations",
            "cnsa-2.0",
            "--no-fail",
        ])
        .assert()
        .success();

    assert
        .stdout(contains("crypto-catalog/primitive"))
        .stdout(contains("transitional"))
        .stdout(contains("CNSA 2.0"));
}
