mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch10-textbook-rules/Cargo.toml";

#[test]
fn ch10_textbook_rules() {
    let output = cryptolint()
        .args(["--manifest-path", MANIFEST, "--format", "json", "--no-fail"])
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

    assert_eq!(count("primitive-misuse/aes-cbc"), 1, "AES-CBC misuse");
    assert_eq!(count("primitive-misuse/custom-rng"), 1, "custom RNG");
    assert_eq!(
        count("primitive-misuse/small-rsa-exponent"),
        1,
        "small RSA exponent"
    );
    assert_eq!(
        count("primitive-misuse/non-approved-ec-curve"),
        1,
        "non-approved EC curve"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(1));
    assert_eq!(summary["warn"].as_u64(), Some(6));
    assert_eq!(summary["info"].as_u64(), Some(1));
}
