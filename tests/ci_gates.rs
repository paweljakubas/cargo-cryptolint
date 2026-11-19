mod common;

use common::cryptolint;
use predicates::str::contains;
use std::fs;
use std::io::Write;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

fn config_with(content: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file
}

fn baseline_with_all_findings() -> tempfile::NamedTempFile {
    let baseline = tempfile::NamedTempFile::new().unwrap();
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--write-baseline",
            baseline.path().to_str().unwrap(),
            "--no-fail",
        ])
        .assert()
        .success();
    baseline
}

#[test]
fn ci_deny_gate_fails_when_exceeded() {
    let config = config_with("[ci]\ndeny = 0\n");
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains(
            "CI gate breached: 3 deny-level finding(s) exceed threshold 0",
        ));
}

#[test]
fn ci_deny_gate_passes_when_under_threshold() {
    let config = config_with("[ci]\ndeny = 5\n");
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--no-fail",
        ])
        .assert()
        .success()
        .stderr(predicates::str::is_empty());
}

#[test]
fn ci_new_deny_gate_fails_for_new_findings() {
    let config = config_with("[ci]\nnew_deny = 0\n");
    let baseline = tempfile::NamedTempFile::new().unwrap();
    // Empty baseline means every finding is "new".
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains(
            "CI gate breached: 3 new deny-level finding(s) exceed threshold 0",
        ));
}

#[test]
fn ci_gate_respects_no_fail() {
    let config = config_with("[ci]\ndeny = 0\n");
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--no-fail",
        ])
        .assert()
        .success()
        .stderr(contains("CI gate breached"));
}

#[test]
fn ci_new_deny_gate_ignores_baselined_findings() {
    let config = config_with("[ci]\nnew_deny = 0\n");
    let baseline = baseline_with_all_findings();
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicates::str::is_empty());
}

#[test]
fn ci_new_deny_gate_counts_only_unbaselined_findings() {
    let config = config_with("[ci]\nnew_deny = 0\n");
    let baseline = baseline_with_all_findings();
    let mut lines: Vec<String> = fs::read_to_string(baseline.path())
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    lines.pop();
    fs::write(baseline.path(), lines.join("\n") + "\n").unwrap();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains(
            "CI gate breached: 1 new deny-level finding(s) exceed threshold 0",
        ));
}

#[test]
fn ci_total_deny_gate_counts_baselined_findings() {
    let config = config_with("[ci]\ndeny = 2\n");
    let baseline = baseline_with_all_findings();
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--config",
            config.path().to_str().unwrap(),
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains(
            "CI gate breached: 3 deny-level finding(s) exceed threshold 2",
        ));
}
