#![allow(dead_code)]

use assert_cmd::Command;
use predicates::str::contains;

pub fn cryptolint() -> Command {
    Command::cargo_bin("cargo-cryptolint").expect("binary should build")
}

pub fn human_output(manifest: &str) -> String {
    let output = cryptolint()
        .args(["--manifest-path", manifest])
        .output()
        .expect("command should run");

    assert_eq!(output.status.code(), Some(1), "deny findings should exit 1");

    String::from_utf8(output.stdout).expect("stdout should be utf-8")
}

pub fn assert_detects(manifest: &str, rule_ids: &[&str], deny: usize, warn: usize, info: usize) {
    let total = deny + warn + info;
    let mut assert = cryptolint()
        .args(["--manifest-path", manifest])
        .assert()
        .failure();

    for rule_id in rule_ids {
        assert = assert.stdout(contains(format!("error[{rule_id}]")));
    }

    assert = assert
        .stdout(contains("= attack:"))
        .stdout(contains("= help:"))
        .stdout(contains("= fingerprint: blake3:"))
        .stdout(contains(format!(
            "{total} finding(s): {deny} deny, {warn} warn, {info} info"
        )));

    let stdout =
        String::from_utf8(assert.get_output().stdout.clone()).expect("stdout should be utf-8");
    assert!(!stdout.contains("safe.rs"), "clean file was reported");
}

pub fn assert_no_fail(manifest: &str, count: usize) {
    cryptolint()
        .args(["--manifest-path", manifest, "--no-fail"])
        .assert()
        .success()
        .stdout(contains(format!("{count} finding(s)")));
}
