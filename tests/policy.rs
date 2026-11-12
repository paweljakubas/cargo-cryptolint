mod common;

use common::cryptolint;
use predicates::str::contains;

#[test]
fn policy_file_overrides_severity() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/weak_hash_md5/Cargo.toml",
            "--policy",
            "tests/fixtures/policy/lenient.toml",
        ])
        .assert()
        .success()
        .stdout(contains("warning[weak-hash/md5]"))
        .stdout(contains("3 finding(s): 0 deny, 3 warn, 0 info"));
}

#[test]
fn builtin_policy_name_works() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/weak_hash_md5/Cargo.toml",
            "--policy",
            "default",
        ])
        .assert()
        .failure()
        .stdout(contains("error[weak-hash/md5]"))
        .stdout(contains("3 finding(s): 3 deny, 0 warn, 0 info"));
}

#[test]
fn policy_extends_builtin_profile() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/secret_lifecycle/Cargo.toml",
            "--policy",
            "tests/fixtures/policy/debug-deny.toml",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[secret-lifecycle/insecure-debug]"))
        .stdout(contains("15 finding(s): 3 deny, 12 warn, 0 info"));
}

#[test]
fn policy_allowlist_is_additive() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/config_allowlist/Cargo.toml",
            "--policy",
            "tests/fixtures/policy/allow-lib.toml",
        ])
        .assert()
        .success()
        .stdout(contains(
            "0 finding(s): 0 deny, 0 warn, 0 info; 2 allowed by policy",
        ))
        .stdout(contains("src/lib.rs"))
        .stdout(contains("src/legacy.rs"));
}
