mod common;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch35-migration-planner/Cargo.toml";

#[test]
fn migration_plan_contains_priorities() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "migration",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("# Crypto-Agility Migration Plan"));
    assert!(stdout.contains("## Priority 1: Quantum-vulnerable signatures and key agreement"));
    assert!(stdout.contains("## Priority 2: Deprecated hashes, ciphers, and modes"));
    assert!(stdout.contains("## Priority 3: Other findings to address"));
    assert!(stdout.contains("## Algorithm transitions per authority"));
    assert!(stdout.contains("## Migration checklist"));
    assert!(stdout.contains("MD5"));
    assert!(stdout.contains("SHA-1"));
    assert!(stdout.contains("weak-hash/md5"));
}
