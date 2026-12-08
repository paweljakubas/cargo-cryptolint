mod common;

use common::cryptolint;
use serde_json::Value;

const MANIFEST: &str = "tests/fixtures/inventory_pqc/Cargo.toml";

#[test]
fn inventory_detects_pqc_standard_and_candidate_algorithms() {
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
    let items = report["items"].as_array().expect("items array");

    let find = |name: &str| {
        items
            .iter()
            .find(|item| item["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing inventory item {name}: {items:?}"))
    };

    for name in [
        "ML-KEM",
        "ML-DSA",
        "SLH-DSA",
        "Kyber",
        "Dilithium",
        "SPHINCS+",
        "Falcon",
        "HQC",
        "Classic McEliece",
        "BIKE",
        "NTRU",
        "NTRU Prime",
        "FrodoKEM",
        "XMSS",
        "LMS",
    ] {
        assert_eq!(
            find(name)["quantum_safety"].as_str(),
            Some("quantum_safe"),
            "{name} should be quantum-safe"
        );
    }

    for name in ["ML-KEM", "ML-DSA", "SLH-DSA", "XMSS", "LMS"] {
        assert_eq!(
            find(name)["approval"].as_str(),
            Some("approved"),
            "{name} should be approved"
        );
    }

    for name in [
        "Kyber",
        "Dilithium",
        "SPHINCS+",
        "Falcon",
        "HQC",
        "Classic McEliece",
        "BIKE",
        "NTRU",
        "NTRU Prime",
        "FrodoKEM",
        "Picnic",
    ] {
        assert_eq!(
            find(name)["approval"].as_str(),
            Some("transitional"),
            "{name} should be transitional"
        );
    }

    for name in ["SIKE", "Rainbow", "GeMSS"] {
        assert_eq!(
            find(name)["quantum_safety"].as_str(),
            Some("quantum_vulnerable"),
            "{name} should be quantum-vulnerable/broken"
        );
        assert_eq!(
            find(name)["approval"].as_str(),
            Some("forbidden"),
            "{name} should be forbidden"
        );
    }

    let pqc = &report["pqc_readiness"];
    assert!(
        pqc["quantum_safe_count"].as_u64().unwrap() >= 15,
        "PQC algorithms should be counted: {pqc}"
    );
    assert!(
        pqc["quantum_vulnerable_count"].as_u64().unwrap() >= 3,
        "broken PQC algorithms should be counted as vulnerable: {pqc}"
    );
}
