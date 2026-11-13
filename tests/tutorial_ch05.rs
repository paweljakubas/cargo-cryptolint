mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch05-secret-lifecycle/Cargo.toml";

#[test]
fn ch05_secret_lifecycle_rules() {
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

    assert_eq!(
        count("secret-lifecycle/insecure-debug"),
        1,
        "Debug on secret-like type"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-clone"),
        1,
        "Clone on secret-like type"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-display"),
        1,
        "Display on secret-like type"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-copy"),
        1,
        "Copy on secret-like type"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-serialize"),
        1,
        "Serialize on secret-like type"
    );
    assert_eq!(
        count("secret-lifecycle/missing-zeroize"),
        1,
        "Missing Zeroize on secret-like type"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(6));
    assert_eq!(summary["info"].as_u64(), Some(0));
}
