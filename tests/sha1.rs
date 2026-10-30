use assert_cmd::Command;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/weak_hash_sha1/Cargo.toml";

fn cryptolint() -> Command {
    Command::cargo_bin("cargo-cryptolint").expect("binary should build")
}

#[test]
fn detects_sha1_and_fails_by_default() {
    let assert = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .assert()
        .failure()
        .stdout(contains("error[weak-hash/sha1]"))
        .stdout(contains("src/lib.rs:"))
        .stdout(contains("= attack:"))
        .stdout(contains("= help:"))
        .stdout(contains("= fingerprint: blake3:"))
        .stdout(contains("3 finding(s): 3 deny, 0 warn, 0 info"));

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(!stdout.contains("safe.rs"));
}

#[test]
fn no_fail_exits_zero() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("3 finding(s)"));
}

#[test]
fn human_output_snapshot() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    insta::assert_snapshot!(stdout);
}
