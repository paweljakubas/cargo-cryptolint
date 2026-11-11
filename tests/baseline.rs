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
fn text_baseline_suppresses_known_findings() {
    let baseline = NamedTempFile::new().expect("temp file");

    let first = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("first run should succeed");
    let first_report: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("valid json");
    let fingerprints: Vec<String> = first_report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| {
            f["fingerprint"]
                .as_str()
                .expect("fingerprint string")
                .to_string()
        })
        .collect();

    let mut text = String::from("# baseline\n");
    for fp in &fingerprints {
        text.push_str(fp);
        text.push('\n');
    }
    fs::write(baseline.path(), text).expect("write baseline");

    let second = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "json",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("second run should succeed");

    let second_report: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("valid json");
    assert!(
        second_report["findings"]
            .as_array()
            .expect("findings array")
            .is_empty()
    );
}

#[test]
fn write_baseline_creates_compact_fingerprint_file() {
    let baseline = NamedTempFile::new().expect("temp file");

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--write-baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("write-baseline run should succeed");

    let content = fs::read_to_string(baseline.path()).expect("read baseline");
    assert!(content.contains("# cargo-cryptolint baseline"));
    assert!(content.contains("One fingerprint per line"));
    assert!(content.contains("blake3:"));
    assert_eq!(
        content.lines().filter(|l| l.starts_with("blake3:")).count(),
        3
    );

    let second = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "json",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("second run should succeed");

    let second_report: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("valid json");
    assert!(
        second_report["findings"]
            .as_array()
            .expect("findings array")
            .is_empty()
    );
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

#[test]
fn diff_reports_resolved_baseline_fingerprints() {
    let baseline = NamedTempFile::new().expect("temp file");

    let first = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("first run should succeed");
    let first_report: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("valid json");
    let fingerprints: Vec<String> = first_report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| {
            f["fingerprint"]
                .as_str()
                .expect("fingerprint string")
                .to_string()
        })
        .collect();

    let mut text = String::from("# baseline\n");
    for fp in &fingerprints {
        text.push_str(fp);
        text.push('\n');
    }
    // Add a fingerprint that no longer exists in the current scan.
    text.push_str("blake3:0000000000000000000000000000000000000000000000000000000000000000\n");
    fs::write(baseline.path(), text).expect("write baseline");

    let second = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "json",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--diff",
            "--no-fail",
        ])
        .output()
        .expect("second run should succeed");

    let second_report: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("valid json");
    let resolved = second_report["resolved"]
        .as_array()
        .expect("resolved array");
    assert_eq!(
        resolved.len(),
        1,
        "expected one resolved baseline fingerprint: {resolved:?}"
    );
    assert!(
        resolved[0].as_str().unwrap().starts_with("blake3:00000000"),
        "resolved fingerprint should be the synthetic one"
    );
    assert_eq!(
        second_report["summary"]["resolved"].as_u64(),
        Some(1),
        "summary should report one resolved fingerprint"
    );
}
