mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/constant_time/Cargo.toml";

#[test]
fn detects_non_constant_time_operations_on_secrets() {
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
        messages.iter().any(|m| m.contains("== comparison")),
        "should flag == on secrets: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("branch on secret")),
        "should flag branch on secret: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("match on secret")),
        "should flag match on secret: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("< comparison")),
        "should flag < ordering comparison on secrets: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("assert_eq! macro compares secrets")),
        "should flag assert_eq! macro on secrets: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains(".clamp() on secret")),
        "should flag .clamp() on secrets: {messages:?}"
    );

    let constant_time: Vec<_> = findings
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("secret-lifecycle/constant-time"))
        .collect();

    assert!(
        constant_time.len() >= 8,
        "expected at least eight constant-time findings: {constant_time:?}"
    );
}

#[test]
fn ignores_public_comparisons() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let public_snippets: Vec<_> = findings
        .iter()
        .filter(|f| {
            f["snippet"]
                .as_str()
                .unwrap_or("")
                .contains("public_compare")
        })
        .collect();
    assert!(
        public_snippets.is_empty(),
        "should not flag public u64 comparison: {public_snippets:?}"
    );
}
