mod common;

use common::cryptolint;
use predicates::prelude::*;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn writes_audit_package() {
    let tempdir = tempfile::tempdir().unwrap();
    let dir = tempdir.path();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--audit-package",
            &dir.to_string_lossy(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Wrote audit package to"));

    let summary = std::fs::read_to_string(dir.join("summary.md")).unwrap();
    assert!(summary.contains("# Cryptographic Audit Evidence Package"));
    assert!(summary.contains("Findings Summary"));
    assert!(summary.contains("Inventory Summary"));
    assert!(summary.contains("Files Scanned"));

    assert!(dir.join("metadata.json").is_file());
    assert!(dir.join("findings.json").is_file());
    assert!(dir.join("findings.md").is_file());
    assert!(dir.join("dependencies.json").is_file());
    assert!(dir.join("inventory.json").is_file());
    assert!(dir.join("inventory.csv").is_file());
    assert!(dir.join("rule-coverage.json").is_file());
    assert!(dir.join("catalog.md").is_file());
    assert!(dir.join("ir-summary.md").is_file());
    assert!(dir.join("maturity-scorecard.md").is_file());

    let ir = std::fs::read_to_string(dir.join("ir-summary.md")).unwrap();
    assert!(ir.contains("# Incident Response Cryptographic Snapshot"));
    assert!(ir.contains("## Weak spots"));
    assert!(ir.contains("## Key-material file locations"));
    assert!(ir.contains("## Supply-chain snapshot"));

    let maturity = std::fs::read_to_string(dir.join("maturity-scorecard.md")).unwrap();
    assert!(maturity.contains("# Codebase Security Maturity Scorecard"));

    let metadata = std::fs::read_to_string(dir.join("metadata.json")).unwrap();
    assert!(metadata.contains("cargo-cryptolint"));
    assert!(metadata.contains("tool_version"));
    assert!(metadata.contains("schema_version"));

    let coverage = std::fs::read_to_string(dir.join("rule-coverage.json")).unwrap();
    assert!(coverage.contains("weak-hash/md5"));
    assert!(coverage.contains("supply-chain/vulnerable-crypto-crate"));

    let findings = std::fs::read_to_string(dir.join("findings.md")).unwrap();
    assert!(findings.contains("weak-hash/md5"));
}
