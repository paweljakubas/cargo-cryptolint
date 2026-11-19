use std::path::Path;

use crate::engine::ScanOutcome;
use crate::finding::Severity;
use crate::report::maturity;

pub fn render(outcome: &ScanOutcome, project_path: &Path) -> String {
    let grade = maturity::overall_grade(outcome, project_path);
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
    output.push_str(&format!("| Compliance | {} |\n", compliance.label()));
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
    output.push_str(&format!(
        "**{}**: {}.\n",
        compliance.detail(),
        compliance.reason()
    ));

    output.push('\n');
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComplianceStatus {
    Pass,
    ConditionalPass,
    Fail,
}

impl ComplianceStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::ConditionalPass => "conditional pass",
            Self::Fail => "fail",
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::ConditionalPass => "Conditional pass",
            Self::Fail => "Fail",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Pass => "no deny or warn findings",
            Self::ConditionalPass => "warnings remain but no deny-level findings",
            Self::Fail => "active deny-level findings violate policy",
        }
    }
}

fn compliance_status(outcome: &ScanOutcome) -> ComplianceStatus {
    if outcome
        .findings
        .iter()
        .any(|f| f.severity == Severity::Deny)
    {
        ComplianceStatus::Fail
    } else if outcome
        .findings
        .iter()
        .any(|f| f.severity == Severity::Warn)
    {
        ComplianceStatus::ConditionalPass
    } else {
        ComplianceStatus::Pass
    }
}

fn count(outcome: &ScanOutcome, severity: Severity) -> usize {
    outcome
        .findings
        .iter()
        .filter(|f| f.severity == severity)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Finding;

    fn outcome(severities: &[Severity]) -> ScanOutcome {
        ScanOutcome {
            files_scanned: 0,
            parsed: 0,
            parse_errors: 0,
            findings: severities
                .iter()
                .map(|severity| Finding {
                    severity: *severity,
                    ..Finding::default()
                })
                .collect(),
            baselined: Vec::new(),
            allowed: Vec::new(),
            suppressed: Vec::new(),
            resolved: Vec::new(),
            extra_rules: Vec::new(),
            inventory: Vec::new(),
        }
    }

    #[test]
    fn compliance_status_uses_severity_precedence() {
        assert_eq!(compliance_status(&outcome(&[])), ComplianceStatus::Pass);
        assert_eq!(
            compliance_status(&outcome(&[Severity::Info])),
            ComplianceStatus::Pass
        );
        assert_eq!(
            compliance_status(&outcome(&[Severity::Info, Severity::Warn])),
            ComplianceStatus::ConditionalPass
        );
        assert_eq!(
            compliance_status(&outcome(&[Severity::Info, Severity::Warn, Severity::Deny])),
            ComplianceStatus::Fail
        );
    }

    #[test]
    fn compliance_status_labels_match_detail() {
        for status in [
            ComplianceStatus::Pass,
            ComplianceStatus::ConditionalPass,
            ComplianceStatus::Fail,
        ] {
            assert!(status.detail().eq_ignore_ascii_case(status.label()));
            assert!(!status.reason().is_empty());
        }
    }
}
