use crate::engine::ScanOutcome;
use crate::finding::Finding;

const HEADERS: &[&str] = &[
    "rule_id",
    "short_id",
    "severity",
    "confidence",
    "path",
    "line",
    "column",
    "message",
    "cwe",
    "attack",
    "help",
    "references",
    "fingerprint",
];

pub fn render(outcome: &ScanOutcome) -> String {
    let mut lines = Vec::with_capacity(outcome.findings.len() + 1);
    lines.push(
        HEADERS
            .iter()
            .map(|h| escape_field(h))
            .collect::<Vec<_>>()
            .join(","),
    );

    for finding in &outcome.findings {
        lines.push(row(finding));
    }

    lines.join("\n") + "\n"
}

fn row(finding: &Finding) -> String {
    let severity = format!("{:?}", finding.severity).to_lowercase();
    let confidence = format!("{:?}", finding.confidence).to_lowercase();
    let references = finding.references.join("; ");
    let path = finding.location.path.to_string_lossy();

    let fields = vec![
        escape_field(&finding.rule_id),
        escape_field(&finding.short_id),
        escape_field(&severity),
        escape_field(&confidence),
        escape_field(&path),
        escape_field(&finding.location.line.to_string()),
        escape_field(&finding.location.column.to_string()),
        escape_field(&finding.message),
        escape_field(finding.cwe.as_deref().unwrap_or("")),
        escape_field(&finding.attack),
        escape_field(&finding.help),
        escape_field(&references),
        escape_field(&finding.fingerprint),
    ];

    fields.join(",")
}

fn escape_field(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        let escaped = value.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}
