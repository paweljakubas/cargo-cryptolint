mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/suppression/Cargo.toml";

#[test]
fn suppression_ignores_all_rules_on_line() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"))
        .stdout(contains("2 finding(s): 2 deny, 0 warn, 0 info"));
}

#[test]
fn suppression_tracks_justification_in_json() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"suppressed\""));
    assert!(stdout.contains("\"suppressed\": true"));
    assert!(stdout.contains("\"suppression_justification\": \"legacy compat\""));
    assert!(stdout.contains("\"suppression_kind\": \"inSource\""));
}

#[test]
fn suppression_tracks_in_sarif() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"kind\": \"inSource\""));
    assert!(stdout.contains("\"justification\": \"legacy compat\""));
}

#[test]
fn require_suppression_rules_rejects_bare_ignore() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--no-fail",
            "--require-suppression-rules",
        ])
        .output()
        .expect("command should run");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid suppression"));
    assert!(stderr.contains("missing required rule IDs"));

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    // The bare `cryptolint:ignore` no longer suppresses, so all three md5 findings remain.
    assert!(stdout.contains("3 finding(s): 3 deny, 0 warn, 0 info"));
}

#[test]
fn require_suppression_justification_rejects_missing_reason() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--no-fail",
            "--require-suppression-justification",
        ])
        .output()
        .expect("command should run");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid suppression"));
    assert!(stderr.contains("missing required justification"));

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    // Only the justified suppression remains effective; the other three md5 calls are active.
    assert!(stdout.contains("4 finding(s): 4 deny, 0 warn, 0 info"));
}
