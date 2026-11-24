mod common;

use common::{cryptolint, human_output};
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/aes_cbc/Cargo.toml";
const RULE_ID: &str = "primitive-misuse/aes-cbc";

#[test]
fn detects_aes_cbc_and_warns_by_default() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    assert!(
        !output.status.success(),
        "findings should produce a non-zero exit"
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(
        stdout.contains(&format!("warning[{RULE_ID}]")),
        "should emit aes-cbc warning"
    );
    assert!(
        stdout.contains("6 finding(s): 2 deny, 4 warn, 0 info"),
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
    assert.stdout(contains("6 finding(s)"));
}

#[test]
fn human_output_snapshot() {
    insta::assert_snapshot!(human_output(FIXTURE));
}
