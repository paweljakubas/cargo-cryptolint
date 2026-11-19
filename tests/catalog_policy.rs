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

#[test]
fn custom_catalog_matches_generic_curve_type() {
    let assert = cryptolint()
        .args([
            "--manifest-path",
            "examples/tutorial/ch09-primitive-misuse/Cargo.toml",
            "--recommendations-file",
            "examples/custom-catalog/catalog.toml",
            "--no-fail",
        ])
        .assert()
        .success();

    assert
        .stdout(contains(
            "error[crypto-catalog/primitive]: secp256k1 is forbidden under my-org",
        ))
        .stdout(contains("Use ML-DSA instead"));
}
