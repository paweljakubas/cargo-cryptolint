mod common;

use common::cryptolint;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/secret_taint/Cargo.toml";

#[test]
fn detects_secret_exposure_sinks() {
    let output = cryptolint()
        .args(["--manifest-path", FIXTURE, "--format", "json", "--no-fail"])
        .output()
        .expect("command should run");

    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    let report: Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = report["findings"].as_array().expect("findings array");

    let messages: Vec<&str> = findings
        .iter()
        .map(|f| f["message"].as_str().unwrap())
        .collect();

    assert!(
        messages
            .iter()
            .any(|m| m.contains("format!") || m.contains("println!")),
        "should flag logging/formatting macros: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains(".clone()")),
        "should flag clone on secret: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("to_string")),
        "should flag serialization of secret: {messages:?}"
    );

    let config_name_leaks: Vec<_> = findings
        .iter()
        .filter(|f| f["snippet"].as_str().unwrap_or("").contains("config.name"))
        .collect();
    assert!(
        config_name_leaks.is_empty(),
        "should not flag non-secret field config.name: {config_name_leaks:?}"
    );

    let config_key_leaks: Vec<_> = findings
        .iter()
        .filter(|f| f["snippet"].as_str().unwrap_or("").contains("config.key"))
        .collect();
    assert!(
        !config_key_leaks.is_empty(),
        "should flag secret field config.key: {config_key_leaks:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["snippet"]
                    .as_str()
                    .unwrap_or("")
                    .contains("println!(\"{:?}\", key)")
        }),
        "should flag secret returned from method flowing to sink: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["snippet"]
                    .as_str()
                    .unwrap_or("")
                    .contains("config.key.to_string()")
                && f["location"]["line"].as_u64() == Some(106)
        }),
        "should flag secret field access via call-return type propagation: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["snippet"]
                    .as_str()
                    .unwrap_or("")
                    .contains("other.key.to_string()")
                && f["location"]["line"].as_u64() == Some(121)
        }),
        "should flag secret field access via method-return type propagation: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(126)
        }),
        "should flag secret field bound via local destructuring: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(130)
        }),
        "should flag secret field bound via parameter destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(135)
        }),
        "should flag secret field bound via match destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(141)
        }),
        "should flag secret field bound via for-loop destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(149)
        }),
        "should flag tuple-struct constructed secret values: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(154)
        }),
        "should flag secret bindings from tuple-struct destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(158)
        }),
        "should flag macro sinks on containers carrying secret fields: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(163)
        }),
        "should flag secret field bound via if-let destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(170)
        }),
        "should flag secret field bound via while-let destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(176)
        }),
        "should flag secret value bound directly in if-let: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(182)
        }),
        "should flag secret field bound via let-else destructuring: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(188)
        }),
        "should flag secret propagated through try operator: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(194)
        }),
        "should flag binding from secret match scrutinee: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(200)
        }),
        "should flag binding from secret if-let scrutinee: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(206)
        }),
        "should flag binding from secret for-loop scrutinee: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(212)
        }),
        "should flag secret bound from Option-wrapped parameter: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(218)
        }),
        "should flag secret bound from Result-wrapped parameter: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(226)
        }),
        "should flag secret wrapped in Option constructor: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(235)
        }),
        "should flag secret returned in wrapper type: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(247)
        }),
        "should flag nested secret field bound via if-let on Result: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(260)
        }),
        "should flag secret field on config unwrapped from Option result: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(266)
        }),
        "should flag tuple containing secret: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(271)
        }),
        "should flag array containing secret: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(276)
        }),
        "should flag indexed element from secret array: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(280)
        }),
        "should flag dereferenced secret reference: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(289)
        }),
        "should flag secret destructured from tuple-returning call: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(295)
        }),
        "should flag secret destructured from array slice pattern: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(304)
        }),
        "should flag secret destructured from option tuple return: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(309)
        }),
        "should flag secret tuple field access: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(314)
        }),
        "should flag secret unwrapped from option: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(324)
        }),
        "should flag secret returned from if expression: {findings:?}"
    );

    assert!(
        findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(333)
        }),
        "should flag secret returned from match expression: {findings:?}"
    );

    assert!(
        !findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure")
                && f["location"]["line"].as_u64() == Some(338)
        }),
        "should not flag a literal that merely contains the word 'secret'"
    );

    for finding in findings {
        if finding["rule_id"].as_str() == Some("secret-lifecycle/taint-exposure") {
            assert!(!finding["fixes"].as_array().unwrap().is_empty());
        }
    }
}
