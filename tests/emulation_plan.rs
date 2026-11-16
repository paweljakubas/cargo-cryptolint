mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch41-emulation-plans/Cargo.toml";

#[test]
fn emulation_plan_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "emulation-plan",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("adversary_emulation_plan:"))
        .stdout(contains("TTP-000"))
        .stdout(contains("weak-hash/md5"))
        .stdout(contains("Craft an MD5 collision"));
}

#[test]
fn human_output_contains_red_team_procedure() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("= red-team procedure:"));
}
