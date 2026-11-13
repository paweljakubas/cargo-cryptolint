mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch06-memory-hygiene/Cargo.toml";

#[test]
fn ch06_memory_hygiene_rules() {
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

    assert_eq!(count("memory-hygiene/static-secret"), 1, "static secret");
    assert_eq!(
        count("memory-hygiene/secret-clear-fallacy"),
        1,
        "clear on secret container"
    );
    assert_eq!(count("memory-hygiene/secret-leaked"), 1, "Box::leak secret");
    assert_eq!(
        count("memory-hygiene/unsafe-secret-boundary"),
        1,
        "unsafe block referencing secret"
    );
    assert_eq!(
        count("memory-hygiene/secret-raw-pointer"),
        1,
        "secret exposed as raw pointer"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(5));
    assert_eq!(summary["info"].as_u64(), Some(0));
}
