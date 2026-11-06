mod common;

use std::fs;

use common::cryptolint;
use predicates::str::contains;
use tempfile::TempDir;

const FIXTURE: &str = "tests/fixtures/fixable";

fn copy_fixture(temp: &TempDir) -> std::path::PathBuf {
    let src = std::path::Path::new(FIXTURE);
    let dst = temp.path().to_path_buf();
    fs::create_dir_all(dst.join("src")).expect("create src dir");
    fs::copy(src.join("Cargo.toml"), dst.join("Cargo.toml")).expect("copy Cargo.toml");
    fs::copy(src.join("src/lib.rs"), dst.join("src/lib.rs")).expect("copy lib.rs");
    dst.join("Cargo.toml")
}

#[test]
fn dry_run_fix_prints_replacements() {
    let temp = TempDir::new().expect("temp dir");
    let manifest = copy_fixture(&temp);

    cryptolint()
        .args([
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--dry-run-fix",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("Replace thread_rng() with OsRng"))
        .stdout(contains("Increase RSA key size to 2048 bits"))
        .stdout(contains("rand::rngs::OsRng"))
        .stdout(contains("2048"));
}

#[test]
fn fix_applies_safe_replacements() {
    let temp = TempDir::new().expect("temp dir");
    let manifest = copy_fixture(&temp);

    cryptolint()
        .args([
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--fix",
            "--no-fail",
        ])
        .assert()
        .success();

    let fixed = fs::read_to_string(temp.path().join("src/lib.rs")).expect("read fixed file");

    assert!(
        fixed.contains("rand::rngs::OsRng"),
        "thread_rng() call should be replaced: {fixed}"
    );
    assert!(
        !fixed.contains("thread_rng()"),
        "no remaining thread_rng() calls: {fixed}"
    );
    assert!(
        fixed.contains("2048"),
        "RSA key size should be 2048: {fixed}"
    );
    assert!(
        !fixed.contains("1024"),
        "no remaining 1024 key size: {fixed}"
    );
}
