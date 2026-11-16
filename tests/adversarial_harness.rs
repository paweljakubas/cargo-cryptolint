mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch45-adversarial-harnesses/Cargo.toml";

#[test]
fn generates_adversarial_harnesses() {
    let temp = tempfile::tempdir().unwrap();
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--generate-adversarial-harnesses",
            &temp.path().join("harnesses").to_string_lossy(),
            "--run-adversarial-tests",
        ])
        .assert()
        .success()
        .stdout(contains("Generated adversarial harnesses:"))
        .stdout(contains("fuzz_target.rs"))
        .stdout(contains("proptest.rs"))
        .stdout(contains("randomness_check.sh"))
        .stdout(contains("fault_injection.rs"))
        .stdout(contains("constant_time.rs"));

    let dir = temp.path().join("harnesses");
    assert!(dir.join("fuzz_target.rs").is_file());
    assert!(dir.join("proptest.rs").is_file());
    assert!(dir.join("randomness_check.sh").is_file());
    assert!(dir.join("fault_injection.rs").is_file());
    assert!(dir.join("constant_time.rs").is_file());
}
