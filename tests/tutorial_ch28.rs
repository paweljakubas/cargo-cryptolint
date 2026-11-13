mod common;

use common::{assert_no_fail, cryptolint};

const FIXTURE: &str = "examples/tutorial/ch28-adversary-metadata/Cargo.toml";

#[test]
fn human_output_contains_adversary_metadata() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("error[weak-hash/md5]"));
    assert!(stdout.contains("= exploit scenario:"));
    assert!(stdout.contains("= mitre:"));
    assert!(stdout.contains("= cvss:"));
    assert!(stdout.contains("= blue-team:"));
    assert!(stdout.contains("= sdlc:"));
    assert!(stdout.contains("T1550"));
    assert!(stdout.contains("CVSS:4.0"));
}

#[test]
fn json_output_contains_adversary_metadata() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"exploit_scenario\""));
    assert!(stdout.contains("\"mitre_techniques\""));
    assert!(stdout.contains("\"cvss_score\""));
    assert!(stdout.contains("\"cvss_vector\""));
    assert!(stdout.contains("\"blue_team_recommendation\""));
    assert!(stdout.contains("\"sdlc_recommendation\""));
}

#[test]
fn exits_cleanly() {
    assert_no_fail(FIXTURE, 1);
}
