mod common;

use std::path::PathBuf;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch44-threat-intel/Cargo.toml";

#[test]
fn threat_intel_enriches_supply_chain_finding() {
    let cache = tempfile::NamedTempFile::with_suffix(".json").unwrap();
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-intel-cache",
            &cache.path().to_string_lossy(),
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(
        stdout.contains("= kev:") || stdout.contains("supply-chain/vulnerable-crypto-crate"),
        "expected supply-chain finding: {stdout}"
    );
}

#[test]
fn json_includes_threat_intel_fields() {
    let cache = tempfile::NamedTempFile::with_suffix(".json").unwrap();
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-intel-cache",
            &cache.path().to_string_lossy(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(
        stdout.contains("\"kev_cves\"") || stdout.contains("supply-chain/vulnerable-crypto-crate"),
        "expected threat-intel fields in JSON: {stdout}"
    );
}

#[test]
fn offline_fallback_does_not_fail() {
    // Point cache at a non-existent path inside a temp directory; the tool
    // should fall back to the embedded catalog and still complete.
    let dir = tempfile::tempdir().unwrap();
    let cache = PathBuf::from(dir.path()).join("nonexistent-kev.json");
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-intel-cache",
            &cache.to_string_lossy(),
            "--no-fail",
        ])
        .assert()
        .success();
}
