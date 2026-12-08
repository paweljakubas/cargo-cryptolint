mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/primitive_misuse/Cargo.toml";

#[test]
fn primitive_misuse_rules() {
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

    assert_eq!(count("primitive-misuse/aes-ecb"), 1, "AES-ECB misuse");
    assert_eq!(
        count("primitive-misuse/rsa-pkcs1v15"),
        1,
        "RSA PKCS#1 v1.5 misuse"
    );
    assert_eq!(count("primitive-misuse/md5-hmac"), 2, "HMAC-MD5 misuse");
    assert_eq!(
        count("primitive-misuse/static-nonce"),
        0,
        "literal-array IV/nonce constants are classified as space-comm/static-iv"
    );
    assert_eq!(
        count("primitive-misuse/deterministic-ecdsa"),
        1,
        "deterministic ECDSA"
    );
    assert_eq!(
        count("primitive-misuse/weak-kdf-params"),
        2,
        "weak KDF parameters"
    );

    assert_eq!(count("space-comm/static-iv"), 3, "space static IV");

    let summary = report["summary"].as_object().expect("summary object");
    // deny = catalog AES-ECB + primitive-misuse AES-ECB + md5-hmac * 2 + space static-iv * 3
    assert_eq!(summary["deny"].as_u64(), Some(7));
    // warn = PQC RSA + primitive-misuse RSA PKCS#1 v1.5 + deterministic ECDSA
    assert_eq!(summary["warn"].as_u64(), Some(3));
    assert_eq!(summary["info"].as_u64(), Some(2));
}
