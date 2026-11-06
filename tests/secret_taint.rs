mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/secret_taint/Cargo.toml";

#[test]
fn detects_secret_exposure_sinks() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let messages: Vec<&str> = findings
        .iter()
        .map(|f| f["message"].as_str().unwrap())
        .collect();

    assert!(
        messages
            .iter()
            .any(|m| m.contains("format!") || m.contains("println!")),
        "should flag logging/formatting macros: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains(".clone()")),
        "should flag clone on secret: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("to_string")),
        "should flag serialization of secret: {messages:?}"
    );

    for finding in findings {
        if finding["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure") {
            assert!(!finding["fixes"].as_array().unwrap().is_empty());
        }
    }
}
