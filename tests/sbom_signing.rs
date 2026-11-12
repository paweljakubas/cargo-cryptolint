mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/sbom_signing/Cargo.toml";

#[test]
fn sbom_and_signing_rules() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let count = |rule_id: &str| {
        findings
            .iter()
            .filter(|f| f["rule_id"].as_str() == Some(rule_id))
            .count()
    };

    assert_eq!(
        count("supply-chain/sbom-metadata"),
        1,
        "should flag missing SBOM metadata"
    );
    assert_eq!(
        count("artifact-security/unsigned-release"),
        1,
        "should flag unsigned release workflow"
    );

    let messages: Vec<&str> = findings
        .iter()
        .map(|f| f["message"].as_str().unwrap())
        .collect();

    assert!(
        messages
            .iter()
            .any(|m| m.contains("Cargo.toml is missing SBOM-relevant metadata")),
        "expected SBOM metadata message: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("does not sign or checksum artifacts")),
        "expected unsigned release message: {messages:?}"
    );
}
