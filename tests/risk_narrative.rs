mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch47-risk-narrative/Cargo.toml";

#[test]
fn attestation_includes_risk_narrative() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attestation",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("Purple-team risk narrative"))
        .stdout(contains("Highest-impact attack chain"))
        .stdout(contains("Most likely threat actor"))
        .stdout(contains("Top control gaps"));
}

#[test]
fn audit_package_summary_includes_risk_narrative() {
    let temp = tempfile::tempdir().unwrap();
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--audit-package",
            &temp.path().to_string_lossy(),
            "--no-fail",
        ])
        .assert()
        .success();

    let summary = std::fs::read_to_string(temp.path().join("summary.md")).unwrap();
    assert!(summary.contains("Purple-team risk narrative"));
}
