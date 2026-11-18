mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch48-space-flight-crypto/Cargo.toml";

#[test]
fn ch48_space_flight_crypto_rules() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MANIFEST,
            "--policy",
            "aerospace",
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

    assert_eq!(count("space-comm/sdls-weak-aead"), 1, "AES-CTR without MAC");
    assert_eq!(count("space-comm/static-iv"), 1, "static IV");
    assert_eq!(
        count("space-update/unsigned-firmware"),
        1,
        "unsigned firmware update"
    );
    assert_eq!(
        count("space-boot/unsafe-secure-boot"),
        1,
        "secure boot bypass"
    );

    // Verify SPARTA mapping appears in JSON.
    let sdls = findings
        .iter()
        .find(|f| f["rule_id"].as_str() == Some("space-comm/sdls-weak-aead"))
        .expect("sdls finding");
    let sparta = sdls["sparta_techniques"]
        .as_array()
        .expect("sparta array");
    assert!(sparta.iter().any(|v| v.as_str() == Some("ST0003")));

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(4));
}
