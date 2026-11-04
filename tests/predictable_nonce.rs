mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/predictable_nonce/Cargo.toml";

#[test]
fn flags_predictable_nonces_as_warning() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        output.status.success(),
        "warnings should not fail by default: {stdout}"
    );
    assert!(stdout.contains("warning[rng-misuse/predictable-nonce]"));
    assert!(stdout.contains("let nonce = [0u8; 12]"));
    assert!(stdout.contains("copy_from_slice"));
    assert!(stdout.contains("iv.fill(0)"));
    assert!(stdout.contains("nonce = [0; 12]"));
    assert!(stdout.contains("4 finding(s): 0 deny, 4 warn, 0 info"));
}
