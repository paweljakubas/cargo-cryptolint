mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "examples/tutorial/Cargo.toml";

#[test]
fn tutorial_rules() {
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

    assert_eq!(count("rng-misuse/thread-rng"), 2, "thread_rng misuse");
    assert_eq!(
        count("rng-misuse/predictable-nonce"),
        2,
        "predictable nonce"
    );
    assert_eq!(count("primitive-misuse/rsa-pkcs1v15"), 1, "RSA PKCS#1v15");
    assert_eq!(count("pqc/classical-algorithm"), 1, "classical algorithm");
    assert_eq!(
        count("secret-lifecycle/taint-exposure"),
        2,
        "secret value reaches formatting macro"
    );
    assert_eq!(
        count("secret-lifecycle/constant-time"),
        1,
        "non-constant-time secret comparison"
    );

    assert_eq!(
        count("secret-lifecycle/insecure-debug"),
        1,
        "Debug on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-clone"),
        1,
        "Clone on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-display"),
        1,
        "Display on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-copy"),
        1,
        "Copy on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/insecure-serialize"),
        1,
        "Serialize on secret-like types"
    );
    assert_eq!(
        count("secret-lifecycle/missing-zeroize"),
        8,
        "Missing Zeroize on secret-like types"
    );

    assert_eq!(count("memory-hygiene/static-secret"), 1, "static secret");
    assert_eq!(
        count("memory-hygiene/secret-clear-fallacy"),
        5,
        "clear/resize/truncate/shrink_to_fit on secret containers"
    );
    assert_eq!(count("memory-hygiene/secret-leaked"), 1, "Box::leak secret");
    assert_eq!(
        count("memory-hygiene/unsafe-secret-boundary"),
        1,
        "unsafe block referencing secret"
    );
    assert_eq!(
        count("memory-hygiene/secret-raw-pointer"),
        1,
        "secret exposed as raw pointer"
    );

    assert_eq!(count("supply-chain/sbom-metadata"), 1, "SBOM metadata");

    let summary = report["summary"].as_object().expect("summary object");
    assert_eq!(summary["deny"].as_u64(), Some(2));
    assert_eq!(summary["warn"].as_u64(), Some(30));
    assert_eq!(summary["info"].as_u64(), Some(0));
}
