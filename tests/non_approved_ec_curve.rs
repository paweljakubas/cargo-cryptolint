mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/non_approved_ec_curve/Cargo.toml";
const RULE_ID: &str = "primitive-misuse/non-approved-ec-curve";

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
fn detects_non_approved_ec_curves_and_warns_by_default() {
    let stdout = fixture_output();
    assert!(
        stdout.contains(&format!("warning[{RULE_ID}]")),
        "should emit non-approved-ec-curve warning"
    );
    assert!(
        stdout.contains("5 finding(s): 0 deny, 4 warn, 1 info"),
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
    assert.stdout(contains("5 finding(s)"));
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(fixture_output());
}
