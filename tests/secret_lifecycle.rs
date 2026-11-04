mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/secret_lifecycle/Cargo.toml";

#[test]
fn flags_debug_on_secret_like_types() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        output.status.success(),
        "warnings should not fail by default: {stdout}"
    );
    assert!(stdout.contains("warning[secret-lifecycle/insecure-debug]"));
    assert!(stdout.contains("SecretKey"));
    assert!(stdout.contains("PrivateKey"));
    assert!(stdout.contains("UserPassword"));
    assert!(stdout.contains("3 finding(s): 0 deny, 3 warn, 0 info"));
    assert!(!stdout.contains("PublicKey"));
    assert!(!stdout.contains("AnotherSecretKey"));
    assert!(!stdout.contains("PlainSecret"));
}
