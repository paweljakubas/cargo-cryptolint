mod common;

use common::cryptolint;
use predicates::str::contains;
use serde_json::Value;

#[test]
fn rsa_min_bits_param_filters_smaller_keys() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/weak_rsa/Cargo.toml",
            "--config",
            "tests/fixtures/rule_params/rsa_min_512.toml",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("RSA key size cannot be statically verified"))
        .stdout(contains("1 finding(s): 1 deny, 0 warn, 0 info"));
}

#[test]
fn hardcoded_secret_entropy_threshold_filters_low_entropy() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/hardcoded_secret/Cargo.toml",
            "--config",
            "tests/fixtures/rule_params/hardcoded_entropy.toml",
            "--format",
            "json",
            "--no-fail",
        ])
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
        "{messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("secret")),
        "{messages:?}"
    );
    assert!(messages.iter().any(|m| m.contains("AWS")), "{messages:?}");
    assert!(
        !messages.iter().any(|m| m.contains("password")),
        "low-entropy password should be filtered: {messages:?}"
    );
    assert!(
        !messages.contains(&"Possible hardcoded token"),
        "low-entropy token should be filtered: {messages:?}"
    );
    assert!(
        !messages.iter().any(|m| m.contains("GitHub")),
        "low-entropy GitHub token should be filtered: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("PEM")),
        "high-entropy PEM key should not be filtered: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("JWT")),
        "high-entropy JWT should not be filtered: {messages:?}"
    );
    assert!(
        messages.len() >= 3,
        "expected at least the high-entropy findings: {messages:?}"
    );
}
