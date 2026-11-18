mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch50-automotive-crypto/Cargo.toml";

#[test]
fn ch50_automotive_crypto_rules() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MANIFEST,
            "--policy",
            "automotive",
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

    assert_eq!(count("auto-ota/unsigned-update"), 1, "unsigned OTA");
    assert_eq!(count("auto-comm/plain-can-frame"), 1, "plain CAN frame");
    assert_eq!(count("auto-key/hardcoded-ecu-key"), 1, "hardcoded ECU key");

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(3));
    assert_eq!(summary["warn"].as_u64(), Some(0));
}
