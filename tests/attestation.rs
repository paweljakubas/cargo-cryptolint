mod common;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch36-attestation/Cargo.toml";

#[test]
fn attestation_report_contains_summary() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attestation",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("# Cryptographic Attestation Summary"));
    assert!(stdout.contains("| Project |"));
    assert!(stdout.contains("| Date |"));
    assert!(stdout.contains("| Scanner version |"));
    assert!(stdout.contains("| Findings |"));
    assert!(stdout.contains("| Maturity grade |"));
    assert!(stdout.contains("| Compliance |"));
    assert!(stdout.contains("## Findings summary"));
    assert!(stdout.contains("## Compliance determination"));
    assert!(stdout.contains("## Authorized sign-off"));
    assert!(stdout.contains("weak-hash/md5"));
}
