mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/memory_hygiene/Cargo.toml";

#[test]
fn memory_hygiene_rules() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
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

    assert_eq!(
        count("memory-hygiene/static-secret"),
        4,
        "static/const secret-like values"
    );
    assert_eq!(
        count("memory-hygiene/secret-forgotten"),
        3,
        "mem::forget / ManuallyDrop on secret-like values"
    );
    assert_eq!(
        count("memory-hygiene/secret-to-growable-buffer"),
        5,
        "secret-like values converted to Vec/String"
    );
    assert_eq!(
        count("memory-hygiene/secret-raw-pointer"),
        6,
        "secret-like values exposed as raw pointers"
    );
    assert_eq!(
        count("memory-hygiene/manual-zeroize-raw-ptr"),
        1,
        "manual zeroization through raw pointers"
    );
    assert_eq!(
        count("memory-hygiene/secret-clear-fallacy"),
        5,
        "clear/resize/truncate/shrink_to_fit on secret containers"
    );
    assert_eq!(
        count("memory-hygiene/secret-leaked"),
        2,
        "Box::leak / Box::into_raw on secret values"
    );
    assert_eq!(
        count("memory-hygiene/unsafe-secret-boundary"),
        2,
        "unsafe blocks referencing secret values"
    );

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(0));
    assert_eq!(summary["warn"].as_u64(), Some(29));
    assert_eq!(summary["info"].as_u64(), Some(1));
}
