mod common;

use std::fs;

use common::cryptolint;
use tempfile::TempDir;

#[test]
fn init_writes_default_config() {
    let temp = TempDir::new().expect("temp dir");

    cryptolint()
        .current_dir(&temp)
        .arg("--init")
        .assert()
        .success()
        .stdout("Created cargo-cryptolint.toml\n");

    let config = temp.path().join("cargo-cryptolint.toml");
    assert!(config.exists());

    let content = fs::read_to_string(&config).expect("read config");
    assert!(content.contains("[rules]"));
    assert!(content.contains("\"weak-hash/md5\" = \"deny\""));
    assert!(content.contains("[[allowlist]]"));
    assert!(content.contains("reason = \"Only used in test fixtures\""));
}

#[test]
fn init_respects_quiet() {
    let temp = TempDir::new().expect("temp dir");

    cryptolint()
        .current_dir(&temp)
        .args(["--init", "--quiet"])
        .assert()
        .success()
        .stdout("");

    assert!(temp.path().join("cargo-cryptolint.toml").exists());
}
