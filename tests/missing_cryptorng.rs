use assert_cmd::Command;

const FIXTURE: &str = "tests/fixtures/missing_cryptorng/Cargo.toml";

fn cryptolint() -> Command {
    Command::cargo_bin("cargo-cryptolint").expect("binary should build")
}

#[test]
fn flags_missing_cryptorng_bound_as_warning() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        output.status.success(),
        "warnings should not fail by default: {stdout}"
    );
    assert!(stdout.contains("warning[rng-misuse/missing-cryptorng-bound]"));
    assert!(stdout.contains("generate_key"));
    assert!(stdout.contains("generate_nonce"));
    assert!(stdout.contains("derive_secret"));
    assert!(stdout.contains("3 finding(s): 0 deny, 3 warn, 0 info"));
    assert!(!stdout.contains("generate_key_safe"));
    assert!(!stdout.contains("shuffle_deck"));
}
