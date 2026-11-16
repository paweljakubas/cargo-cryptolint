mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch42-detection-rules/Cargo.toml";

#[test]
fn detection_rules_pack_is_written() {
    let temp = tempfile::tempdir().unwrap();
    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    cryptolint()
        .args([
            "--manifest-path",
            &manifest.to_string_lossy(),
            "--format",
            "detection-rules",
            "--no-fail",
        ])
        .current_dir(temp.path())
        .assert()
        .success()
        .stdout(contains("Wrote detection-rule pack to"));

    let pack = temp.path().join("cargo-cryptolint-detection-rules");
    assert!(pack.join("sigma/rules.yml").is_file());
    assert!(pack.join("suricata/rules.rules").is_file());
    assert!(pack.join("yara/rules.yar").is_file());
    assert!(pack.join("osquery/queries.sql").is_file());
    assert!(pack.join("auditd/rules.rules").is_file());
    assert!(pack.join("ebpf/trace.c").is_file());
}
