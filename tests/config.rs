mod common;

use common::cryptolint;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

#[test]
fn disables_rule_via_config() {
    let fixture = "tests/fixtures/config_disable/Cargo.toml";
    let config = "tests/fixtures/config_disable/cargo-cryptolint.toml";

    cryptolint()
        .args(["--manifest-path", fixture, "--config", config])
        .assert()
        .failure()
        .stdout(contains("error[weak-hash/sha1]"))
        .stdout(contains("3 finding(s): 3 deny, 0 warn, 0 info"))
        .stdout(contains("error[weak-hash/md5]").not());
}

#[test]
fn discovers_config_beside_manifest() {
    let fixture = "tests/fixtures/config_allowlist/Cargo.toml";

    cryptolint()
        .args(["--manifest-path", fixture])
        .assert()
        .success()
        .stdout(contains("warning[weak-hash/md5]"))
        .stdout(contains("src/lib.rs"))
        .stdout(contains("Allowed by policy"))
        .stdout(contains("allowed[weak-hash/md5]"))
        .stdout(contains("src/legacy.rs"))
        .stdout(contains(
            "1 finding(s): 0 deny, 1 warn, 0 info; 1 allowed by policy",
        ));
}

#[test]
fn expired_allowlist_is_ignored() {
    let fixture = "tests/fixtures/config_allowlist/Cargo.toml";
    let config = "tests/fixtures/config_allowlist/expired.toml";

    cryptolint()
        .args(["--manifest-path", fixture, "--config", config])
        .assert()
        .failure()
        .stdout(contains("error[weak-hash/md5]"))
        .stdout(contains("src/lib.rs"))
        .stdout(contains("src/legacy.rs"))
        .stdout(contains("2 finding(s): 2 deny, 0 warn, 0 info"));
}
