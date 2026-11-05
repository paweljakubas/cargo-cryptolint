mod common;

use common::cryptolint;

const FIXTURE: &str = "tests/fixtures/ffi_crypto/Cargo.toml";

#[test]
fn flags_openssl_ffi_symbols_as_warning() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");

    assert!(
        output.status.success(),
        "warnings should not fail by default: {stdout}"
    );
    assert!(stdout.contains("warning[ffi-crypto/openssl-weak-symbol]"));
    assert!(stdout.contains("MD5 is cryptographically broken"));
    assert!(stdout.contains("SHA-1 is cryptographically broken"));
    assert!(stdout.contains("DES and 3DES are insecure"));
    assert!(stdout.contains("RC4 is cryptographically broken"));
    assert!(stdout.contains("AEAD cipher via FFI"));
    assert!(stdout.contains("5 finding(s): 0 deny, 5 warn, 0 info"));
    assert!(!stdout.contains("EVP_sha256"));
}
