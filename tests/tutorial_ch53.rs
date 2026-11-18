mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch53-military-assurance/Cargo.toml";

#[test]
fn ch53_military_assurance_clean() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MANIFEST,
            "--policy",
            "military",
            "--format",
            "json",
            "--no-fail",
        ])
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

    assert_eq!(count("mil-update/unsigned-field-load"), 0);
    assert_eq!(count("mil-boot/unmeasured-boot"), 0);
    assert_eq!(count("mil-key/missing-key-escrow"), 0);
}
