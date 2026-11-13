mod common;

use common::cryptolint;
use predicates::prelude::*;

const FIXTURE: &str = "tests/fixtures/weak_hash_md5/Cargo.toml";

#[test]
fn auditor_note_appears_in_output() {
    let notes = tempfile::NamedTempFile::with_suffix(".json").unwrap();
    std::fs::write(
        notes.path(),
        r#"{
  "blake3:d1a983ac3a5cd2e5ff4bbfb34304bc54": {
    "status": "true-positive",
    "note": "Confirmed: this MD5 usage signs legacy payloads."
  }
}"#,
    )
    .unwrap();

    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--audit-notes",
            &notes.path().to_string_lossy(),
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("auditor status: true-positive"))
        .stdout(predicate::str::contains("Confirmed: this MD5 usage"));
}
