mod common;

use common::cryptolint;
use predicates::str::contains;
use serde_json::Value;

const FIXTURE: &str = "examples/tutorial/ch46-purple-metrics/Cargo.toml";

#[test]
fn purple_metrics_output() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "purple-metrics",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let metrics: Value = serde_json::from_str(&stdout).expect("valid JSON");

    assert!(metrics["attack_paths"].is_number());
    assert!(metrics["mapped_techniques"].is_number());
    assert!(metrics["techniques_with_detection_rules"].is_number());
    assert!(metrics["detection_coverage_percent"].is_number());
    assert!(metrics["mean_cvss"].is_number());
    assert!(metrics["mean_threat_actor_score"].is_number());
    assert!(metrics["kev_count"].is_number());
}

#[test]
fn purple_metrics_human_header() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "purple-metrics",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("attack_paths"));
}
