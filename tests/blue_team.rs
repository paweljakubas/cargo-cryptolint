mod common;

use common::cryptolint;

const FIXTURE: &str = "examples/tutorial/ch30-blue-team-report/Cargo.toml";

#[test]
fn blue_team_report_contains_sections() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "blue-team",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("# Blue-Team Cryptographic Detection Report"));
    assert!(stdout.contains("## Summary"));
    assert!(stdout.contains("## T1550"));
    assert!(stdout.contains("### Log sources"));
    assert!(stdout.contains("### Findings"));
    assert!(stdout.contains("### Tuning notes"));
    assert!(stdout.contains("weak-hash/md5"));
    assert!(stdout.contains("Response playbook summary"));
}
