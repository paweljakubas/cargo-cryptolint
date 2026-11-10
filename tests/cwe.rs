mod common;

use common::cryptolint;
use serde_json::Value;

const MD5_FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn json_includes_cwe() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    assert!(!findings.is_empty());
    for finding in findings {
        assert_eq!(
            finding["cwe"].as_str(),
            Some("CWE-327"),
            "MD5 findings should map to CWE-327: {finding}"
        );
    }
}

#[test]
fn cwe_filter_includes_matching_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--cwe",
            "CWE-327",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("error[weak-hash/md5]"));
}

#[test]
fn cwe_filter_excludes_non_matching_findings() {
    cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--cwe",
            "CWE-326",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("no findings"));
}

#[test]
fn sarif_includes_cwe_in_rule_and_result() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MD5_FIXTURE,
            "--format",
            "sarif",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let sarif: Value = serde_json::from_str(&stdout).expect("valid sarif");

    let driver = &sarif["runs"][0]["tool"]["driver"];
    let rule = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"].as_str() == Some("weak-hash/md5"))
        .expect("md5 rule in tool driver");
    assert_eq!(rule["properties"]["cwe"].as_str(), Some("CWE-327"));

    let result = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .first()
        .expect("at least one result");
    assert_eq!(result["properties"]["cwe"].as_str(), Some("CWE-327"));
}
