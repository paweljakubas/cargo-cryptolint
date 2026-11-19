mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/nonce_reuse/Cargo.toml";

#[test]
fn nonce_reuse_is_detected_once_per_variable() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON report");
    let findings = report["findings"].as_array().expect("findings array");
    let reuse: Vec<_> = findings
        .iter()
        .filter(|finding| finding["rule_id"] == "rng-misuse/nonce-reuse")
        .collect();

    assert_eq!(reuse.len(), 1, "one finding per reused nonce variable");
    assert!(
        reuse[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("nonce/IV variable `nonce`"))
    );
    assert!(
        reuse[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("2 encryption calls"))
    );
}
