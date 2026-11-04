use serde::Serialize;

use crate::engine::ScanOutcome;
use crate::finding::Finding;

#[derive(Serialize)]
struct JsonReport<'a> {
    version: &'static str,
    findings: &'a [Finding],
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
}

pub fn render(findings: &[Finding], outcome: &ScanOutcome) -> String {
    let summary = Summary {
        files_scanned: outcome.files_scanned,
        parsed: outcome.parsed,
        parse_errors: outcome.parse_errors,
        deny: count(findings, crate::finding::Severity::Deny),
        warn: count(findings, crate::finding::Severity::Warn),
        info: count(findings, crate::finding::Severity::Info),
    };

    let report = JsonReport {
        version: env!("CARGO_PKG_VERSION"),
        findings,
        summary,
    };

    serde_json::to_string_pretty(&report).expect("JSON serialization should not fail")
}

fn count(findings: &[Finding], severity: crate::finding::Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}
