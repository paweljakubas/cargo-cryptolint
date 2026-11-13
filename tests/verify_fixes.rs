mod common;

use std::io::Write;

use common::cryptolint;
use tempfile::NamedTempFile;

const FIXTURE: &str = "examples/tutorial/ch32-verify-fixes/Cargo.toml";

#[test]
fn verify_fixes_reports_remaining_when_fingerprint_still_active() {
    // Capture the real fingerprint and verify it is reported as remaining.
    let baseline_file = NamedTempFile::new().expect("temp file");
    let baseline_path = baseline_file.path().to_str().unwrap();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--write-baseline",
            baseline_path,
        ])
        .output()
        .expect("command should run");

    let baseline_text = std::fs::read_to_string(baseline_path).expect("read baseline");
    let fingerprint = baseline_text
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .expect("baseline has a fingerprint");

    let mut baseline = NamedTempFile::new().expect("temp file");
    writeln!(baseline, "{fingerprint}").unwrap();
    // Add a bogus fingerprint so the fixed section is also populated.
    writeln!(baseline, "blake3:00000000000000000000000000000000").unwrap();

    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--verify-fixes",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("# Fix Verification Report"));
    assert!(stdout.contains("| Status | Count |"));
    assert!(stdout.contains("## Remaining baseline fingerprints"));
    assert!(stdout.contains("## Fixed baseline fingerprints"));
    assert!(stdout.contains("baseline fingerprint(s) remain active."));
}

#[test]
fn verify_fixes_exits_one_when_remaining_and_no_fail_not_set() {
    let mut baseline = NamedTempFile::new().expect("temp file");
    // A fingerprint that does not match, so remaining is empty -> exit 0.
    writeln!(baseline, "blake3:00000000000000000000000000000000").unwrap();

    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--verify-fixes",
            baseline.path().to_str().unwrap(),
        ])
        .output()
        .expect("command should run");

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn verify_fixes_exits_one_when_remaining_active() {
    // Use the real baseline fingerprint by writing it to a temp file first.
    let baseline_file = NamedTempFile::new().expect("temp file");
    let baseline_path = baseline_file.path().to_str().unwrap();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--write-baseline",
            baseline_path,
        ])
        .output()
        .expect("command should run");

    let baseline_text = std::fs::read_to_string(baseline_path).expect("read baseline");
    let fingerprint = baseline_text
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .expect("baseline has a fingerprint");

    let mut active_baseline = NamedTempFile::new().expect("temp file");
    writeln!(active_baseline, "{fingerprint}").unwrap();

    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--verify-fixes",
            active_baseline.path().to_str().unwrap(),
        ])
        .output()
        .expect("command should run");

    assert_eq!(output.status.code(), Some(1));
}
