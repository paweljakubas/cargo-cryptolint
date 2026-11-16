mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch38-attack-trees/Cargo.toml";

#[test]
fn attack_tree_mermaid_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attack-tree",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("graph TD"))
        .stdout(contains("Compromise system via cryptographic weakness"))
        .stdout(contains("OR: Impact"))
        .stdout(contains("weak-hash/md5"));
}

#[test]
fn attack_tree_dot_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attack-tree",
            "--tree-format",
            "dot",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("digraph attack_tree"))
        .stdout(contains("->"));
}
