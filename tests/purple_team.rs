mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch43-purple-team-playbooks/Cargo.toml";

#[test]
fn purple_team_playbook_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "purple-team",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("# Purple-Team Cryptography Playbook"))
        .stdout(contains("Red step"))
        .stdout(contains("Blue step"))
        .stdout(contains("Expected telemetry"))
        .stdout(contains("Validation"))
        .stdout(contains("weak-hash/md5"));
}
