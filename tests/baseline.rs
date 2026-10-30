mod common;

use std::fs;

use common::cryptolint;
use tempfile::NamedTempFile;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn baseline_suppresses_known_findings() {
    let baseline = NamedTempFile::new().expect("temp file");

    let first = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif", "--no-fail"])
        .output()
        .expect("first run should succeed");
    fs::write(baseline.path(), first.stdout).expect("write baseline");

    let second = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "sarif",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("second run should succeed");

    let stdout = String::from_utf8(second.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("\"results\": []"));
}

#[test]
fn baseline_reports_only_new_findings() {
    let baseline = NamedTempFile::new().expect("temp file");

    let first = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif", "--no-fail"])
        .output()
        .expect("first run should succeed");

    // Strip the last result to simulate one previously unknown finding.
    let mut sarif: serde_json::Value = serde_json::from_slice(&first.stdout).expect("valid sarif");
    let results = sarif["runs"][0]["results"]
        .as_array_mut()
        .expect("results array");
    results.pop();
    fs::write(baseline.path(), serde_json::to_string(&sarif).unwrap()).expect("write baseline");

    let second = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "human",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("second run should succeed");

    let stdout = String::from_utf8(second.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("1 finding(s): 1 deny, 0 warn, 0 info"));
}
