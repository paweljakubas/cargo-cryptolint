mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch52-military-crypto/Cargo.toml";

#[test]
fn ch52_military_crypto_rules() {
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

    assert_eq!(
        count("mil-update/unsigned-field-load"),
        1,
        "unsigned field load"
    );
    assert_eq!(count("mil-boot/unmeasured-boot"), 1, "unmeasured boot");
    assert_eq!(count("mil-key/missing-key-escrow"), 1, "missing key escrow");

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(2));
    assert_eq!(summary["warn"].as_u64(), Some(1));
}
