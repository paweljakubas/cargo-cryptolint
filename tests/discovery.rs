use assert_cmd::Command;
use predicates::str::contains;

fn cryptolint() -> Command {
    Command::cargo_bin("cargo-cryptolint").expect("binary should build")
}

#[test]
fn debug_files_lists_fixture_sources() {
    cryptolint()
        .args([
            "--manifest-path",
            "tests/fixtures/simple/Cargo.toml",
            "--debug-files",
        ])
        .assert()
        .success()
        .stdout(contains("src/lib.rs"))
        .stdout(contains("(1 items)"))
        .stdout(contains("no findings"))
        .stdout(contains("scanned 1 files, parsed 1, 0 errors"));
}

#[test]
fn strips_cargo_subcommand_argument() {
    cryptolint()
        .args([
            "cryptolint",
            "--manifest-path",
            "tests/fixtures/simple/Cargo.toml",
            "--debug-files",
        ])
        .assert()
        .success()
        .stdout(contains("src/lib.rs"));
}
