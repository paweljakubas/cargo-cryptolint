mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/pqc_readiness/Cargo.toml";

#[test]
fn flags_classical_algorithms_as_warning() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        output.status.success(),
        "warnings should not fail by default: {stdout}"
    );
    assert!(stdout.contains("warning[pqc/classical-algorithm]"));
    assert!(stdout.contains("Ecdsa"));
    assert!(stdout.contains("Ed25519"));
    assert!(stdout.contains("NistP256"));
    assert!(stdout.contains("X25519"));
    assert!(stdout.contains("Bls12_381"));
    assert!(stdout.contains("Bn254"));
    assert!(stdout.contains("Kzg"));
    assert!(stdout.contains("Groth16"));
    assert!(stdout.contains("8 finding(s): 0 deny, 8 warn, 0 info"));
    assert!(!stdout.contains("Rsa"));
    assert!(!stdout.contains("MlKem"));
}
