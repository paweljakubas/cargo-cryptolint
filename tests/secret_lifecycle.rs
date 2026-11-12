mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/secret_lifecycle/Cargo.toml";

#[test]
fn secret_lifecycle_rules() {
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
        count("secret-lifecycle/insecure-debug"),
        3,
        "Debug on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-clone"),
        2,
        "Clone on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-display"),
        2,
        "Display on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/missing-zeroize"),
        6,
        "Missing Zeroize on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-copy"),
        1,
        "Copy on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-serialize"),
        1,
        "Serialize on secret-like types"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(15));
    assert_eq!(summary["info"].as_u64(), Some(0));
}
