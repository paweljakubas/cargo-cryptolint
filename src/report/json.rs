use serde::Serialize;
use serde_json::Value;

use crate::engine::ScanOutcome;
use crate::finding::Finding;
use crate::report::SCHEMA_VERSION;
use crate::rules;

#[derive(Serialize)]
struct JsonReport {
    version: &'static str,
    schema_version: &'static str,
    metadata: Metadata,
    findings: Vec<Value>,
    allowed: Vec<Value>,
    suppressed: Vec<Value>,
    baselined: Vec<Value>,
    resolved: Vec<String>,
    summary: Summary,
}

#[derive(Serialize)]
struct Metadata {
    name: &'static str,
    version: &'static str,
    schema_version: &'static str,
    rules: Vec<RuleMetadata>,
}

#[derive(Serialize)]
struct RuleMetadata {
    id: String,
    short_id: String,
    default_severity: &'static str,
    standards: &'static [&'static str],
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
    suppressed: usize,
    baselined: usize,
    resolved: usize,
}

pub fn render(outcome: &ScanOutcome) -> String {
    let findings = serialize_findings(&outcome.findings);
    let allowed = serialize_findings(&outcome.allowed);
    let suppressed = serialize_findings(&outcome.suppressed);
    let baselined = serialize_findings(&outcome.baselined);
    let resolved = outcome.resolved.clone();

    let mut rules: Vec<RuleMetadata> = rules::all()
        .iter()
        .map(|rule| RuleMetadata {
            id: rule.id().to_string(),
            short_id: rule.short_id().to_string(),
            default_severity: severity_label(rule.default_severity()),
            standards: rule.standards(),
        })
        .collect();
    rules.extend(outcome.extra_rules.iter().map(|rule| RuleMetadata {
        id: rule.id.clone(),
        short_id: rule.short_id.clone(),
        default_severity: severity_label(rule.default_severity),
        standards: rule.standards,
    }));

    let metadata = Metadata {
        name: "cargo-cryptolint",
        version: env!("CARGO_PKG_VERSION"),
        schema_version: SCHEMA_VERSION,
        rules,
    };

    let summary = Summary {
        files_scanned: outcome.files_scanned,
        parsed: outcome.parsed,
        parse_errors: outcome.parse_errors,
        deny: count(&findings, crate::finding::Severity::Deny),
        warn: count(&findings, crate::finding::Severity::Warn),
        info: count(&findings, crate::finding::Severity::Info),
        allowed: allowed.len(),
        suppressed: suppressed.len(),
        baselined: outcome.baselined.len(),
        resolved: resolved.len(),
    };

    let report = JsonReport {
        version: env!("CARGO_PKG_VERSION"),
        schema_version: SCHEMA_VERSION,
        metadata,
        findings,
        allowed,
        suppressed,
        baselined,
        resolved,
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
                    serde_json::to_value(rules::standards_for(&finding.rule_id))
                        .expect("standards serialization should not fail"),
                );
            }
            value
        })
        .collect()
}

fn count(findings: &[Value], severity: crate::finding::Severity) -> usize {
    let label = severity_label(severity);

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

fn severity_label(severity: crate::finding::Severity) -> &'static str {
    match severity {
        crate::finding::Severity::Deny => "deny",
        crate::finding::Severity::Warn => "warn",
        crate::finding::Severity::Info => "info",
    }
}
