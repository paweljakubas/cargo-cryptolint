mod common;

use common::cryptolint;
use predicates::str::contains;

#[test]
fn list_catalogs_prints_built_in_authorities() {
    cryptolint()
        .args(["--list-catalogs"])
        .assert()
        .success()
        .stdout(contains("nist-sp-800-131a"))
        .stdout(contains("bsi"))
        .stdout(contains("cnsa-2.0"));
}
