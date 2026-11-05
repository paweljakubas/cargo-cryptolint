mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/rules_pack/Cargo.toml";
const PACK: &str = "tests/fixtures/rules_pack/pack.toml";

#[test]
fn loads_and_runs_rules_from_external_pack() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--rules-pack",
            PACK,
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    assert!(
        output.status.success(),
        "pack rules should be warnings/deny but --no-fail"
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");

    let rule_ids: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();

    assert!(
        rule_ids.contains(&"demo/no-md5-path"),
        "path-based pack rule should fire: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"demo/md5-compute-regex"),
        "regex-based pack rule should fire: {rule_ids:?}"
    );

    let metadata_rules: Vec<&str> = report["metadata"]["rules"]
        .as_array()
        .expect("metadata.rules array")
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(metadata_rules.contains(&"demo/no-md5-path"));
    assert!(metadata_rules.contains(&"demo/md5-compute-regex"));
}

#[test]
fn pack_rules_show_up_in_human_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--rules-pack",
            PACK,
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("demo/no-md5-path"))
        .stdout(predicates::str::contains("demo/md5-compute-regex"));
}
