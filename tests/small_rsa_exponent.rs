mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/small_rsa_exponent/Cargo.toml";
const RULE_ID: &str = "primitive-misuse/small-rsa-exponent";

fn fixture_output() -> String {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    assert!(
        output.status.success(),
        "warn-only findings should exit successfully"
    );

    String::from_utf8(output.stdout).expect("stdout should be utf-8")
}

#[test]
fn detects_small_rsa_exponent_and_warns_by_default() {
    let stdout = fixture_output();
    assert!(
        stdout.contains(&format!("warning[{RULE_ID}]")),
        "should emit small-rsa-exponent warning"
    );
    assert!(
        stdout.contains("2 finding(s): 0 deny, 2 warn, 0 info"),
        "expected count"
    );
}

#[test]
fn no_fail_exits_zero() {
    let mut assert = cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success();

    assert = assert.stdout(contains(format!("warning[{RULE_ID}]")));
    assert.stdout(contains("2 finding(s)"));
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(fixture_output());
}
