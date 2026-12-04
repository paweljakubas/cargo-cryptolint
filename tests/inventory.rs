mod common;

use common::cryptolint;
use predicates::str::contains;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/inventory/Cargo.toml";

#[test]
fn inventory_human_lists_primitives() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--inventory", "--no-fail"])
        .assert()
        .success()
        .stdout(contains("SHA-256"))
        .stdout(contains("AES-256-GCM"))
        .stdout(contains("Ed25519"))
        .stdout(contains("total:"))
        .stdout(contains("PQC readiness"))
        .stdout(contains("vulnerable:"));
}

#[test]
fn inventory_json_contains_items_and_summary() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--inventory",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let items = report["items"].as_array().expect("items array");
    let names: Vec<&str> = items
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();

    assert!(names.contains(&"SHA-256"), "{names:?}");
    assert!(names.contains(&"SHA-512"), "{names:?}");
    assert!(names.contains(&"AES-256-GCM"), "{names:?}");
    assert!(names.contains(&"ChaCha20Poly1305"), "{names:?}");
    assert!(names.contains(&"Ed25519"), "{names:?}");
    assert!(names.contains(&"X25519"), "{names:?}");
    assert!(names.contains(&"ML-DSA"), "{names:?}");
    assert!(names.contains(&"ML-KEM"), "{names:?}");
    assert!(names.contains(&"SLH-DSA"), "{names:?}");
    assert!(names.contains(&"HKDF"), "{names:?}");
    assert!(names.contains(&"OsRng"), "{names:?}");

    assert!(report["summary"]["total"].is_number());
    assert!(report["summary"]["by_family"].is_object());
    assert!(report["summary"]["by_approval"].is_object());

    let pqc = &report["pqc_readiness"];
    assert!(pqc["score"].is_number());
    assert!(
        pqc["quantum_safe_count"].as_u64().unwrap() >= 3,
        "ML-DSA, ML-KEM and SLH-DSA should be quantum-safe: {pqc}"
    );
    assert_eq!(
        pqc["quantum_vulnerable_count"].as_u64().unwrap(),
        2,
        "Ed25519 and X25519 should be quantum-vulnerable: {pqc}"
    );
    let vulnerable_names: Vec<&str> = pqc["vulnerable_items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert!(
        vulnerable_names.contains(&"Ed25519"),
        "{vulnerable_names:?}"
    );
    assert!(vulnerable_names.contains(&"X25519"), "{vulnerable_names:?}");
}

#[test]
fn inventory_csv_has_header_and_rows() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--inventory",
            "--format",
            "csv",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(
        stdout.starts_with("family,name,approval,replacement,note,matched_path,path,line,column\n")
    );
    assert!(stdout.contains("SHA-256"));
    assert!(stdout.lines().count() > 1);
}
