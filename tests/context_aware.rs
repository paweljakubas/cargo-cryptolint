mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/context_aware/Cargo.toml";

#[test]
fn context_aware_severity_overrides() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--include-tests",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let by_path: std::collections::HashMap<&str, &str> = findings
        .iter()
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
            )
        })
        .collect();

    assert_eq!(
        by_path.get("src/lib.rs"),
        Some(&"deny"),
        "production code should keep deny severity"
    );
    assert_eq!(
        by_path.get("tests/test.rs"),
        Some(&"warn"),
        "test code should be downgraded to warn"
    );
    assert_eq!(
        by_path.get("benches/bench.rs"),
        Some(&"warn"),
        "bench code should be downgraded to warn"
    );
}
