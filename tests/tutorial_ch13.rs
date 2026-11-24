mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch13-inventory/Cargo.toml";

#[test]
fn ch13_inventory() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            MANIFEST,
            "--inventory",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let items = report["items"].as_array().expect("inventory items array");

    assert_eq!(items.len(), 4, "expected inventory items");
}

#[test]
fn ch13_inventory_rules() {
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

    assert_eq!(count("pqc/classical-algorithm"), 2, "classical algorithms");
    assert_eq!(
        count("crypto-catalog/primitive"),
        1,
        "catalog primitive note"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(3));
    assert_eq!(summary["info"].as_u64(), Some(1));
}
