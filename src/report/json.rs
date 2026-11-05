use serde::Serialize;
use serde_json::Value;

use crate::engine::ScanOutcome;
use crate::finding::Finding;
use crate::rules::standards_for;

#[derive(Serialize)]
struct JsonReport {
    version: &'static str,
    findings: Vec<Value>,
    allowed: Vec<Value>,
    summary: Summary,
}

#[derive(Serialize)]
struct Summary {
    files_scanned: usize,
    parsed: usize,
    parse_errors: usize,
    deny: usize,
    warn: usize,
    info: usize,
    allowed: usize,
}

pub fn render(outcome: &ScanOutcome) -> String {
    let findings = serialize_findings(&outcome.findings);
    let allowed = serialize_findings(&outcome.allowed);

    let summary = Summary {
        files_scanned: outcome.files_scanned,
        parsed: outcome.parsed,
        parse_errors: outcome.parse_errors,
        deny: count(&findings, crate::finding::Severity::Deny),
        warn: count(&findings, crate::finding::Severity::Warn),
        info: count(&findings, crate::finding::Severity::Info),
        allowed: allowed.len(),
    };

    let report = JsonReport {
        version: env!("CARGO_PKG_VERSION"),
        findings,
        allowed,
        summary,
    };

    serde_json::to_string_pretty(&report).expect("JSON serialization should not fail")
}

fn serialize_findings(findings: &[Finding]) -> Vec<Value> {
    findings
        .iter()
        .map(|finding| {
            let mut value =
                serde_json::to_value(finding).expect("finding serialization should not fail");
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "standards".to_string(),
                    serde_json::to_value(standards_for(finding.rule_id))
                        .expect("standards serialization should not fail"),
                );
            }
            value
        })
        .collect()
}

fn count(findings: &[Value], severity: crate::finding::Severity) -> usize {
    let label = match severity {
        crate::finding::Severity::Deny => "deny",
        crate::finding::Severity::Warn => "warn",
        crate::finding::Severity::Info => "info",
    };

    findings
        .iter()
        .filter(|value| {
            value
                .get("severity")
                .and_then(|s| s.as_str())
                .is_some_and(|s| s == label)
        })
        .count()
}
