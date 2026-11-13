mod common;

use std::path::PathBuf;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch34-fuzz-harnesses/Cargo.toml";

#[test]
fn generates_fuzz_and_proptest_harnesses() {
    let tempdir = tempfile::tempdir().unwrap();
    let dir = tempdir.path();

    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--generate-fuzz-harnesses",
            &dir.to_string_lossy(),
        ])
        .output()
        .expect("command should run");

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("Generated fuzz/proptest harnesses"));

    let fuzz = dir.join("fuzz_target.rs");
    let proptest = dir.join("proptest.rs");
    assert!(fuzz.is_file());
    assert!(proptest.is_file());

    let fuzz_source = std::fs::read_to_string(&fuzz).unwrap();
    assert!(fuzz_source.contains("cargo-cryptolint-tutorial-ch34::encrypt"));
    assert!(fuzz_source.contains("cargo-cryptolint-tutorial-ch34::decrypt"));
    assert!(fuzz_source.contains("cargo-cryptolint-tutorial-ch34::parse_header"));

    let proptest_source = std::fs::read_to_string(&proptest).unwrap();
    assert!(proptest_source.contains("encrypt_round_trip"));
    assert!(proptest_source.contains("decrypt_round_trip"));
    assert!(proptest_source.contains("parse_header_round_trip"));
}

#[test]
fn no_matching_functions_reports_empty() {
    let tempdir = tempfile::tempdir().unwrap();
    let dir = tempdir.path();

    // Use a fixture that has no encrypt/decrypt/sign/verify/parse functions.
    let output = cryptolint()
        .args([
            "--manifest-path",
            "examples/tutorial/ch31-maturity-scorecard/Cargo.toml",
            "--generate-fuzz-harnesses",
            &dir.to_string_lossy(),
        ])
        .output()
        .expect("command should run");

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("No fuzz/proptest targets generated"));
    assert!(!PathBuf::from(dir).join("fuzz_target.rs").exists());
}
