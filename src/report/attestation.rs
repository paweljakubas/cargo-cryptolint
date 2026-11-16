use std::path::Path;

use crate::engine::ScanOutcome;
use crate::finding::Severity;
use crate::report::maturity;

pub fn render(outcome: &ScanOutcome, project_path: &Path) -> String {
    let maturity_report = maturity::render(outcome, project_path);
    let grade = extract_overall_grade(&maturity_report);
    let compliance = compliance_status(outcome);

    let mut output = String::new();
    output.push_str("# Cryptographic Attestation Summary\n\n");

    output.push_str("| Field | Value |\n|---|---|\n");
    output.push_str(&format!(
        "| Project | `{}` |\n",
        project_path
            .file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default()
    ));
    output.push_str(&format!(
        "| Date | {} |\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z")
    ));
    output.push_str(&format!(
        "| Scanner version | {} |\n",
        env!("CARGO_PKG_VERSION")
    ));
    output.push_str(&format!(
        "| Schema version | {} |\n",
        crate::report::SCHEMA_VERSION
    ));
    output.push_str(&format!(
        "| Findings | {} active ({} deny, {} warn, {} info) |\n",
        outcome.findings.len(),
        count(outcome, Severity::Deny),
        count(outcome, Severity::Warn),
        count(outcome, Severity::Info)
    ));
    output.push_str(&format!("| Maturity grade | {grade} |\n"));
    output.push_str(&format!("| Compliance | {compliance} |\n"));
    output.push_str(&format!("| Files scanned | {} |\n", outcome.files_scanned));

    output.push_str("\n## Findings summary\n\n");
    if outcome.findings.is_empty() {
        output.push_str("No active findings.\n");
    } else {
        output.push_str("| Rule | Severity | Location |\n|---|---|---|\n");
        for finding in &outcome.findings {
            output.push_str(&format!(
                "| `{}` | {} | `{}:{}` |\n",
                finding.rule_id,
                finding.severity,
                finding.location.path.display(),
                finding.location.line
            ));
        }
    }

    output.push_str("\n## Compliance determination\n\n");
    if outcome
        .findings
        .iter()
        .any(|f| f.severity == Severity::Deny)
    {
        output.push_str("**Fail**: active deny-level findings violate policy.\n");
    } else if outcome
        .findings
        .iter()
        .any(|f| f.severity == Severity::Warn)
    {
        output.push_str("**Conditional pass**: warnings remain but no deny-level findings.\n");
    } else {
        output.push_str("**Pass**: no deny or warn findings.\n");
    }

    output.push_str("\n");
    output.push_str(&crate::report::risk_narrative::render(outcome));

    output.push_str("\n## Authorized sign-off\n\n");
    output.push_str("| Role | Name | Signature | Date |\n");
    output.push_str("|------|------|-----------|------|\n");
    output.push_str("| Security owner | | | |\n");
    output.push_str("| Engineering owner | | | |\n");
    output.push_str("| Auditor | | | |\n");

    output.push_str("\n---\n\n");
    output.push_str("This attestation was generated automatically by cargo-cryptolint. ");
    output.push_str("It summarizes the state of the codebase at the time of scanning and ");
    output.push_str("does not replace a full security audit.\n");

    output
}

fn extract_overall_grade(maturity_report: &str) -> String {
    maturity_report
        .lines()
        .find(|line| line.starts_with("**Overall maturity:**"))
        .and_then(|line| line.split("**Overall maturity:**").nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Unknown".to_string())
}

fn compliance_status(outcome: &ScanOutcome) -> &'static str {
    if outcome
        .findings
        .iter()
        .any(|f| f.severity == Severity::Deny)
    {
        "fail"
    } else {
        "pass"
    }
}

fn count(outcome: &ScanOutcome, severity: Severity) -> usize {
    outcome
        .findings
        .iter()
        .filter(|f| f.severity == severity)
        .count()
}
