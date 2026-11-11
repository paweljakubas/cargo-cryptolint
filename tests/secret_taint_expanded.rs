mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/secret_taint_expanded/Cargo.toml";

#[test]
fn detects_expanded_secret_exposure_sinks() {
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
            .any(|m| m.contains("write(...)") || m.contains("write_all")),
        "should flag file sinks: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("post(...)") || m.contains("write(...) with secret argument")),
        "should flag network sinks: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("set_var")),
        "should flag env sink: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("panic!")),
        "should flag panic sink: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("expect(...)")),
        "should flag expect sink: {messages:?}"
    );
}
