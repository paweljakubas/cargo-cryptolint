mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn json_output_contains_expected_fields() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"version\": \"0.17.0\""));
    assert!(stdout.contains("\"schema_version\": \"0.17.0\""));
    assert!(stdout.contains("\"metadata\""));
    assert!(stdout.contains("\"name\": \"cargo-cryptolint\""));
    assert!(stdout.contains("\"findings\""));
    assert!(stdout.contains("\"allowed\""));
    assert!(stdout.contains("\"rule_id\": \"weak-hash/md5\""));
    assert!(stdout.contains("\"short_id\": \"CR001\""));
    assert!(stdout.contains("\"severity\": \"deny\""));
    assert!(stdout.contains("\"confidence\": \"high\""));
    assert!(stdout.contains("\"summary\""));
    assert!(stdout.contains("\"deny\": 3"));
    assert!(stdout.contains("\"warn\": 0"));
    assert!(stdout.contains("\"info\": 0"));
    assert!(stdout.contains("\"standards\""));
    assert!(stdout.contains("\"NIST-SP-800-131A\""));
}

#[test]
fn json_includes_location_and_fingerprint() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"location\""));
    assert!(stdout.contains("\"path\""));
    assert!(stdout.contains("\"line\""));
    assert!(stdout.contains("\"column\""));
    assert!(stdout.contains("\"fingerprint\""));
    assert!(stdout.contains("\"blake3:"));
}

#[test]
fn human_format_is_default() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"))
        .stdout(contains("3 finding(s)"));
}
