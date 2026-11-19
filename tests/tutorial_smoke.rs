mod common;

use std::fs;
use std::process::Output;

use common::cryptolint;
use serde_json::Value;
use tempfile::NamedTempFile;

const CH02: &str = "examples/tutorial/ch02-first-scan/Cargo.toml";
const CH04: &str = "examples/tutorial/ch04-first-fix/Cargo.toml";
const CI: &str = "examples/ci-tutorial/Cargo.toml";

struct SmokeCase {
    chapter: &'static str,
    args: &'static [&'static str],
    expected: &'static [&'static str],
    exit_code: i32,
}

const CASES: &[SmokeCase] = &[
    SmokeCase {
        chapter: "part1/ch02-first-scan",
        args: &["--manifest-path", CH02, "--no-fail"],
        expected: &[
            "error[weak-hash/md5]",
            "error[rng-misuse/thread-rng]",
            "= attack:",
            "= help:",
            "= refs:",
            "= short id: CR001",
            "= fingerprint: blake3:",
            "2 finding(s): 2 deny, 0 warn, 0 info",
            "scanned 1 files, parsed 1, 0 errors; 0 suppressed",
        ],
        exit_code: 0,
    },
    SmokeCase {
        chapter: "part1/ch04-first-fix",
        args: &["--manifest-path", CH04, "--no-fail"],
        expected: &[
            "error[rng-misuse/thread-rng]",
            "1 finding(s): 1 deny, 0 warn, 0 info",
        ],
        exit_code: 0,
    },
    SmokeCase {
        chapter: "part1/ch04-exit-code",
        args: &["--manifest-path", CH04],
        expected: &["1 finding(s): 1 deny, 0 warn, 0 info"],
        exit_code: 1,
    },
    SmokeCase {
        chapter: "part3/ch15-config",
        args: &["--manifest-path", CI, "--no-fail"],
        expected: &[
            "error[rng-misuse/thread-rng]",
            "warning[rng-misuse/predictable-nonce]",
            "allowed[weak-hash/md5]",
            "2 finding(s): 1 deny, 1 warn, 0 info; 1 allowed by policy",
        ],
        exit_code: 0,
    },
    SmokeCase {
        chapter: "part3/ch16-ci-gate",
        args: &["--manifest-path", CI],
        expected: &["2 finding(s): 1 deny, 1 warn, 0 info; 1 allowed by policy"],
        exit_code: 1,
    },
];

fn run(args: &[&str]) -> Output {
    cryptolint()
        .args(args)
        .output()
        .expect("command should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be utf-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be utf-8")
}

#[test]
fn documented_commands_match_contract() {
    for case in CASES {
        let output = run(case.args);
        assert_eq!(
            output.status.code(),
            Some(case.exit_code),
            "{} exit code",
            case.chapter
        );

        let text = stdout(&output);
        for needle in case.expected {
            assert!(
                text.contains(needle),
                "{} missing {needle:?}\n{text}",
                case.chapter
            );
        }
    }
}

#[test]
fn part1_output_formats_match_contract() {
    let json = run(&["--manifest-path", CH02, "--format", "json", "--no-fail"]);
    assert_eq!(json.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&json.stdout).expect("valid json");
    assert_eq!(report["schema_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["findings"].as_array().map(Vec::len), Some(2));

    let sarif = run(&["--manifest-path", CH02, "--format", "sarif", "--no-fail"]);
    assert_eq!(sarif.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&sarif.stdout).expect("valid sarif");
    assert_eq!(report["version"], "2.1.0");
    assert_eq!(
        report["runs"][0]["results"].as_array().map(Vec::len),
        Some(2)
    );

    let markdown = run(&["--manifest-path", CH02, "--format", "markdown", "--no-fail"]);
    assert_eq!(markdown.status.code(), Some(0));
    let text = stdout(&markdown);
    assert!(text.starts_with("# cargo-cryptolint report"));
    assert!(text.contains("weak-hash/md5"));
    assert!(text.contains("rng-misuse/thread-rng"));
}

#[test]
fn part3_ci_gate_reports_threshold() {
    let output = run(&["--manifest-path", CI]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output).trim(),
        "error: CI gate breached: 1 deny-level finding(s) exceed threshold 0"
    );
}

#[test]
fn part3_baseline_contract() {
    let baseline = NamedTempFile::new().expect("temp baseline");
    let path = baseline.path().to_str().expect("utf-8 path");

    let write = run(&["--manifest-path", CI, "--write-baseline", path]);
    assert_eq!(write.status.code(), Some(0));

    let content = fs::read_to_string(baseline.path()).expect("read baseline");
    assert_eq!(
        content
            .lines()
            .filter(|line| line.starts_with("blake3:"))
            .count(),
        2
    );

    let scan = run(&["--manifest-path", CI, "--baseline", path, "--no-fail"]);
    assert_eq!(scan.status.code(), Some(0));
    assert!(stdout(&scan).contains("0 finding(s): 0 deny, 0 warn, 0 info; 1 allowed by policy"));
}
