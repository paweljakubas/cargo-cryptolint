mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/allowlist/Cargo.toml";

#[test]
fn allowed_finding_is_reported_separately_with_reason() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    assert!(
        output.status.success(),
        "allowed deny finding should not fail the run"
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        stdout.contains("Allowed by policy"),
        "human output should list allowed findings separately: {stdout}"
    );
    assert!(stdout.contains("allowed[weak-hash/md5]"));
    assert!(stdout.contains("Legacy compatibility"));
    assert!(stdout.contains("SEC-42"));
    assert!(stdout.contains("2027-12-31"));
    assert!(stdout.contains("0 finding(s): 0 deny, 0 warn, 0 info; 1 allowed by policy"));
}

#[test]
fn json_report_includes_allowed_array() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");

    let active = report["findings"].as_array().expect("findings array");
    let allowed = report["allowed"].as_array().expect("allowed array");

    assert!(active.is_empty(), "active findings should be empty");
    assert_eq!(allowed.len(), 1);

    let entry = &allowed[0];
    assert_eq!(entry["rule_id"].as_str(), Some("weak-hash/md5"));
    assert_eq!(entry["allowed"].as_bool(), Some(true));
    assert_eq!(
        entry["allow_reason"].as_str(),
        Some("Legacy compatibility; tracked for removal")
    );
    assert_eq!(entry["allow_ticket"].as_str(), Some("SEC-42"));
    assert_eq!(entry["allow_expires"].as_str(), Some("2027-12-31"));

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(0));
    assert_eq!(summary["info"].as_u64(), Some(0));
    assert_eq!(summary["allowed"].as_u64(), Some(1));
}

#[test]
fn sarif_report_marks_allowed_result_as_suppressed() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sarif"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid sarif");

    let results = report["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert_eq!(results.len(), 1);

    let result = &results[0];
    assert_eq!(result["level"].as_str(), Some("none"));
    assert_eq!(
        result["properties"]["cargoCryptolint"]["allowed"].as_bool(),
        Some(true)
    );
    assert_eq!(
        result["properties"]["cargoCryptolint"]["allowReason"].as_str(),
        Some("Legacy compatibility; tracked for removal")
    );
    assert_eq!(
        result["properties"]["cargoCryptolint"]["schemaVersion"].as_str(),
        Some("0.14.0")
    );

    let suppressions = result["suppressions"]
        .as_array()
        .expect("suppressions array");
    assert_eq!(suppressions.len(), 1);
    assert_eq!(suppressions[0]["kind"].as_str(), Some("external"));
    assert_eq!(
        suppressions[0]["justification"].as_str(),
        Some("Legacy compatibility; tracked for removal")
    );
}
