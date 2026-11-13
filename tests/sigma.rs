mod common;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch29-sigma-export/Cargo.toml";

#[test]
fn sigma_output_contains_rules() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sigma", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("title: cargo-cryptolint: MD5 is cryptographically broken"));
    assert!(stdout.contains("title: cargo-cryptolint: SHA-1 is cryptographically broken"));
    assert!(stdout.contains("id: "));
    assert!(stdout.contains("logsource:"));
    assert!(stdout.contains("product: linux"));
    assert!(stdout.contains("category: process_creation"));
    assert!(stdout.contains("detection:"));
    assert!(stdout.contains("condition: selection"));
    assert!(stdout.contains("level: high"));
    assert!(stdout.contains("tags:"));
    assert!(stdout.contains("attack.t1550"));
}

#[test]
fn sigma_output_has_no_findings_message_when_clean() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "sigma", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(!stdout.contains("# No active findings"));
    assert!(stdout.contains("---"));
}
