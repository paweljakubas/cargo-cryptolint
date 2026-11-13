mod common;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch31-maturity-scorecard/Cargo.toml";

#[test]
fn maturity_scorecard_contains_sections() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "maturity",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("# Codebase Security Maturity Scorecard"));
    assert!(stdout.contains("**Overall maturity:**"));
    assert!(stdout.contains("| Criterion | Rating | Evidence | Recommendation |"));
    assert!(stdout.contains("Documentation"));
    assert!(stdout.contains("Testing & CI"));
    assert!(stdout.contains("Access controls"));
    assert!(stdout.contains("Supply-chain hygiene"));
    assert!(stdout.contains("Error handling"));
    assert!(stdout.contains("Crypto lint configuration"));
    assert!(stdout.contains("Crypto policy enforcement"));
    assert!(stdout.contains("## Detailed notes"));
}
