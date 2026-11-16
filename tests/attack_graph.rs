mod common;

use common::cryptolint;
use predicates::str::contains;

const FIXTURE: &str = "examples/tutorial/ch39-attack-graphs/Cargo.toml";

#[test]
fn attack_graph_mermaid_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attack-graph",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("graph TD"))
        .stdout(contains("weak-hash/md5"))
        .stdout(contains("Objective: signature forgery"))
        .stdout(contains("-->"));
}

#[test]
fn attack_graph_dot_output() {
    cryptolint()
        .args([
            "--manifest-path",
            FIXTURE,
            "--format",
            "attack-graph",
            "--graph-format",
            "dot",
            "--no-fail",
        ])
        .assert()
        .success()
        .stdout(contains("digraph attack_graph"))
        .stdout(contains("->"));
}
