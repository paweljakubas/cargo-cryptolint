mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/weak_tls/Cargo.toml";

#[test]
fn detects_weak_tls_protocols() {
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
        messages.iter().any(|m| m.contains("tlsv1")),
        "should flag tlsv1: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Tlsv10")),
        "should flag Tlsv10: {messages:?}"
    );

    assert!(
        !messages.iter().any(|m| m.contains("Tlsv12")),
        "should not flag TLS 1.2: {messages:?}"
    );
}
