mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch40-d3fend/Cargo.toml";

#[test]
fn d3fend_matrix_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "d3fend",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("# D3FEND Countermeasure Matrix"))
        .stdout(contains("weak-hash/md5"))
        .stdout(contains("D3-SU"));
}

#[test]
fn human_output_contains_d3fend() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("= d3fend:"));
}

#[test]
fn json_output_contains_d3fend() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("\"d3fend_techniques\""));
    assert!(stdout.contains("\"D3-SU\""));
}
