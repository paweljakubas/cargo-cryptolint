mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "tests/fixtures/supply_chain/Cargo.toml";

#[test]
fn detects_vulnerable_crypto_crate() {
    cryptolint()
        .args(["--manifest-path", FIXTURE])
        .assert()
        .failure()
        .stdout(contains("error[supply-chain/vulnerable-crypto-crate]"))
        .stdout(contains("rsa 0.9.6"))
        .stdout(contains("RUSTSEC-2023-0071"));
}

#[test]
fn detects_deprecated_crypto_crate() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains("warning[supply-chain/deprecated-crypto-crate]"))
        .stdout(contains("md5 0.7.0"));
}

#[test]
fn detects_unmaintained_crypto_dependency() {
    cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
        .assert()
        .success()
        .stdout(contains(
            "warning[supply-chain/unmaintained-crypto-dependency]",
        ))
        .stdout(contains("rust-crypto 0.2.36"));
}
