mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn csv_output_has_header_and_rows() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "csv", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.starts_with("rule_id,short_id,severity,confidence,path,line,column,"));
    assert!(stdout.contains("weak-hash/md5"));
    assert!(stdout.contains("CR001"));
    assert!(stdout.contains("deny"));
    assert!(stdout.contains("high"));
    assert!(stdout.contains("blake3:"));
}

#[test]
fn junit_output_has_testsuites_and_failures() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "junit", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(stdout.contains("<testsuites>"));
    assert!(stdout.contains("<testsuite name=\"cargo-cryptolint\""));
    assert!(stdout.contains("<testcase classname=\"src/lib.rs\" name=\"weak-hash/md5 (CR001)\">"));
    assert!(stdout.contains("<failure message="));
    assert!(stdout.contains("MD5 is cryptographically broken"));
    assert!(stdout.contains("</testsuite>"));
    assert!(stdout.contains("</testsuites>"));
}

#[test]
fn markdown_output_has_heading_and_finding() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "markdown",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.starts_with("# cargo-cryptolint report"));
    assert!(stdout.contains("## Summary"));
    assert!(stdout.contains("## Findings"));
    assert!(stdout.contains("`weak-hash/md5`"));
    assert!(stdout.contains("`CR001`"));
    assert!(stdout.contains("```rust"));
    assert!(stdout.contains("blake3:"));
}
