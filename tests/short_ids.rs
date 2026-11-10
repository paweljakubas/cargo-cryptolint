mod common;

use std::io::Write;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn config_can_disable_rule_by_short_id() {
    let mut config = tempfile::NamedTempFile::new().expect("temp file");
    writeln!(config, "[rules]").unwrap();
    writeln!(config, "CR001 = \"off\"").unwrap();
    let path = config.into_temp_path();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            path.to_str().unwrap(),
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("no findings"));
}

#[test]
fn json_includes_short_id_for_finding_and_metadata() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(stdout.contains("\"short_id\": \"CR001\""));
    assert!(stdout.contains("\"id\": \"weak-hash/md5\""));
    assert!(stdout.contains("\"short_id\": \"CR001\""));
}
