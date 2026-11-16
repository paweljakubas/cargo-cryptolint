mod common;

use std::io::Write;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch37-threat-actor-profiles/Cargo.toml";

#[test]
fn threat_actor_profile_appears_in_human_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-actor",
            "ransomware",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("threat actor profile: ransomware"))
        .stdout(contains("threat actor score:"));
}

#[test]
fn threat_actor_profile_appears_in_json_output() {
    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-actor",
            "ransomware",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("\"threat_actor_profile\": \"ransomware\""));
    assert!(stdout.contains("\"threat_actor_score\":"));
}

#[test]
fn custom_threat_actor_config_overrides_built_in() {
    let mut temp = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    write!(
        temp,
        r#"
[profiles.ransomware]
techniques = ["T1486:2.0"]
rules = ["weak-hash/md5:1.5"]
"#
    )
    .unwrap();

    let output = cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-actor",
            "ransomware",
            "--threat-actor-config",
            &temp.path().to_string_lossy(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    assert!(stdout.contains("\"threat_actor_profile\": \"ransomware\""));
}

#[test]
fn unknown_profile_warns_without_failing() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--threat-actor",
            "unknown-profile",
            "--no-fail",
        ])
        .assert()
        .success()
        .stderr(contains("warning: cannot apply threat-actor profile"));
}
