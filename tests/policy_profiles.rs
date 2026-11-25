mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn nist_sp_800_57_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "nist-sp-800-57",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn bsi_builtin_profile_resolves() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--policy", "bsi", "--no-fail"])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn fips_140_3_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "fips-140-3",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn cnsa_2_0_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "cnsa-2.0",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn mozilla_modern_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "mozilla-modern",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn pci_dss_v4_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "pci-dss-v4",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn aerospace_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "aerospace",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn automotive_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "automotive",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn military_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "military",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}

#[test]
fn ethereum_pqc_builtin_profile_resolves() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--policy",
            "ethereum-pqc",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("error[weak-hash/md5]"));
}
