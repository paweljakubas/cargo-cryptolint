mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn sarif_output_contains_expected_fields() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"$schema\""));
    assert!(stdout.contains("\"version\": \"2.1.0\""));
    assert!(stdout.contains("\"tool\""));
    assert!(stdout.contains("\"ruleId\": \"weak-hash/md5\""));
    assert!(stdout.contains("\"shortId\": \"CR001\""));
    assert!(stdout.contains("\"level\": \"error\""));
    assert!(stdout.contains("\"uri\": \"src/lib.rs\""));
    assert!(stdout.contains("\"startLine\": 4"));
    assert!(stdout.contains("\"blake3\""));
    assert!(stdout.contains("\"attack\""));
    assert!(stdout.contains("\"help\""));
    assert!(stdout.contains("\"references\""));
    assert!(stdout.contains("\"standards\""));
    assert!(stdout.contains("\"NIST-SP-800-131A\""));
    assert!(stdout.contains("\"cargoCryptolint\""));
    assert!(stdout.contains("\"schemaVersion\": \"0.14.0\""));
}

#[test]
fn sarif_includes_all_rules_in_tool_driver() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"weak-hash/md5\""));
    assert!(stdout.contains("\"weak-hash/sha1\""));
    assert!(stdout.contains("\"weak-cipher/des\""));
    assert!(stdout.contains("\"weak-cipher/rc4\""));
    assert!(stdout.contains("\"weak-rsa/key-size\""));
    assert!(stdout.contains("\"weak-curve/unsafe-curve\""));
    assert!(stdout.contains("\"rng-misuse/thread-rng\""));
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
