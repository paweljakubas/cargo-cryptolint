mod common;

use common::cryptolint;
use predicates::str::contains;

const MD5_FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";
const SECRET_FIXTURE: &str = "tests/fixtures/hardcoded_secret/Cargo.toml";

#[test]
fn default_reports_all_confidences() {
    cryptolint()
        .args(["--manifest-path", SECRET_FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("secret-lifecycle/hardcoded-secret"));
}

#[test]
fn min_confidence_high_hides_low_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            SECRET_FIXTURE,
            "--no-fail",
            "--min-confidence",
            "high",
        ])
        .assert()
        .success()
        .stdout(contains("no findings"));
}

#[test]
fn min_confidence_high_keeps_high_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--no-fail",
            "--min-confidence",
            "high",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"))
        .stdout(contains("confidence: high"));
}

#[test]
fn json_includes_confidence() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("\"confidence\": \"high\""));
}
