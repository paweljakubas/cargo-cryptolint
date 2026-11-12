mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/hardcoded_secret/Cargo.toml";

#[test]
fn detects_hardcoded_secrets() {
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
        messages.iter().any(|m| m.contains("API key")),
        "should flag API key: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("password")),
        "should flag password: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("secret")),
        "should flag secret: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("token")),
        "should flag token: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("AWS")),
        "should flag AWS key: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("PEM")),
        "should flag PEM private key: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("JWT")),
        "should flag JWT: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Stripe")),
        "should flag Stripe key: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("Slack")),
        "should flag Slack token: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("private") && m.contains("key")),
        "should flag private key: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("seed phrase")),
        "should flag BIP-39 seed phrase: {messages:?}"
    );

    assert!(
        !messages.iter().any(|m| m.contains("public description")),
        "should not flag benign description: {messages:?}"
    );
}
