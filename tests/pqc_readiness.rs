mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/pqc_readiness/Cargo.toml";

#[test]
fn flags_classical_algorithms_as_warning() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--no-fail"])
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
    assert!(stdout.contains("Ed448"));
    assert!(stdout.contains("NistP256"));
    assert!(stdout.contains("X25519"));
    assert!(stdout.contains("X448"));
    assert!(stdout.contains("Rsa"));
    assert!(stdout.contains("Dsa"));
    assert!(stdout.contains("ElGamal"));
    assert!(stdout.contains("Pkcs1v15"));
    assert!(stdout.contains("Oaep"));
    assert!(stdout.contains("Pss"));
    assert!(stdout.contains("Bls12_381"));
    assert!(stdout.contains("Bn254"));
    assert!(stdout.contains("Kzg"));
    assert!(stdout.contains("Groth16"));
    assert!(stdout.contains("error[pqc/broken-algorithm]"));
    assert!(stdout.contains("SIKE"));
    assert!(stdout.contains("Rainbow"));
    assert!(stdout.contains("GeMSS"));
    assert!(stdout.contains("warning[pqc/stateful-hash-signature]"));
    assert!(stdout.contains("Xmss"));
    assert!(stdout.contains("Lms"));
    assert!(stdout.contains("30 finding(s): 6 deny, 23 warn, 1 info"));
    assert!(!stdout.contains("MlKem"));
    assert!(!stdout.contains("PairingFailed"));
    assert!(!stdout.contains("pairing_only"));
    assert!(!stdout.contains("groth16_prover"));
    assert!(!stdout.contains("BLS12_381_R_MINUS_1_LE"));
}
