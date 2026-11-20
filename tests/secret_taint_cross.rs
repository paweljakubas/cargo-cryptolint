mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/secret_taint_cross/Cargo.toml";

#[test]
fn detects_cross_function_secret_exposure() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("helper(...) cross-function exposure"))
        .stdout(contains("middle(...) cross-function exposure"))
        .stdout(contains("leak(...) cross-function exposure"))
        .stdout(contains("leak_secret(...) cross-function exposure"))
        .stdout(contains(
            "Secret material may be exposed through println! macro",
        ))
        .stdout(contains("h.leak_secret()"))
        .stdout(contains("leak_holder(...) cross-function exposure"))
        .stdout(contains("println!(\"{:?}\", make_holder().key)"))
        .stdout(contains("take_destructured(...) cross-function exposure"));
}
