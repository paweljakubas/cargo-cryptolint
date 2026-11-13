mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "examples/tutorial/ch02-first-scan/Cargo.toml";

#[test]
fn ch02_first_scan_rules() {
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

    assert_eq!(count("weak-hash/md5"), 1, "MD5 usage");
    assert_eq!(count("rng-misuse/thread-rng"), 1, "thread_rng misuse");

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(2));
    assert_eq!(summary["warn"].as_u64(), Some(0));
    assert_eq!(summary["info"].as_u64(), Some(0));
}
