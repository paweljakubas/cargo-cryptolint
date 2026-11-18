mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch49-space-flight-assurance/Cargo.toml";

#[test]
fn ch49_space_flight_assurance_clean() {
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

    assert_eq!(count("space-comm/sdls-weak-aead"), 0);
    assert_eq!(count("space-comm/static-iv"), 0);
    assert_eq!(count("space-update/unsigned-firmware"), 0);
    assert_eq!(count("space-boot/unsafe-secure-boot"), 0);
}
