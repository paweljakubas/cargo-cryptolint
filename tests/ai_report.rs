mod common;

use common::cryptolint;
use predicates::str::contains;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";
const CONFIG: &str = "tests/fixtures/rule_params/ai_mock.toml";

#[test]
fn ai_explanation_appears_in_human_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            CONFIG,
            "--ai-explain",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("ai-explanation: MD5 is cryptographically broken"));
}

#[test]
fn ai_fix_appears_in_json_output() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            CONFIG,
            "--ai-fix",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let first = findings
        .iter()
        .find(|f| f["rule_id"].as_str() == Some("weak-hash/md5"))
        .expect("md5 finding");
    assert!(
        first["ai_fix"]
            .as_str()
            .unwrap()
            .contains("Sha256::digest"),
        "{first}"
    );
}

#[test]
fn ai_fields_appear_in_sarif_output() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            CONFIG,
            "--ai-fix",
            "--ai-explain",
            "--format",
            "sarif",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let sarif: Value = serde_json::from_str(&stdout).expect("valid sarif");
    let result = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .first()
        .expect("at least one result");
    assert!(result["properties"]["cargoCryptolint"]["aiFix"].is_string());
    assert!(result["properties"]["cargoCryptolint"]["aiExplanation"].is_string());
}
