mod common;

use std::io::Write;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn exclude_rules_by_path_regex() {
    let mut config = tempfile::NamedTempFile::new().expect("temp file");
    writeln!(config, "[[exclude-rules]]").unwrap();
    writeln!(config, "path = \"src/lib\\\\.rs\"").unwrap();
    writeln!(config, "rules = [\"weak-hash/md5\"]").unwrap();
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
fn exclude_rules_supports_short_ids() {
    let mut config = tempfile::NamedTempFile::new().expect("temp file");
    writeln!(config, "[[exclude-rules]]").unwrap();
    writeln!(config, "path = \"src/.*\"").unwrap();
    writeln!(config, "rules = [\"CR001\"]").unwrap();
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
fn exclude_rules_wildcard_drops_all_rules_on_path() {
    let mut config = tempfile::NamedTempFile::new().expect("temp file");
    writeln!(config, "[[exclude-rules]]").unwrap();
    writeln!(config, "path = \"src/.*\"").unwrap();
    writeln!(config, "rules = [\"*\"]").unwrap();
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
fn non_matching_exclude_rules_keep_findings() {
    let mut config = tempfile::NamedTempFile::new().expect("temp file");
    writeln!(config, "[[exclude-rules]]").unwrap();
    writeln!(config, "path = \"tests/.*\"").unwrap();
    writeln!(config, "rules = [\"*\"]").unwrap();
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
        .stdout(predicates::str::contains("error[weak-hash/md5]"));
}
