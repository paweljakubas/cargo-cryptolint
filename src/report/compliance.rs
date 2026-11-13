use std::collections::{BTreeMap, BTreeSet};

use crate::engine::ScanOutcome;
use crate::rules;

/// Render a compliance matrix as Markdown.
///
/// Every standard referenced by the rule set is listed. If the scan produced a
/// finding whose rule maps to that standard, the standard is marked **fail** and
/// the finding is listed. Standards with no findings are marked **pass**.
pub fn render(outcome: &ScanOutcome) -> String {
    let mut standard_findings: BTreeMap<&'static str, Vec<ComplianceFinding>> = BTreeMap::new();
    let mut all_standards: BTreeSet<&'static str> = BTreeSet::new();

    for rule in rules::all() {
        for standard in rule.standards() {
            all_standards.insert(standard);
            standard_findings.entry(standard).or_default();
        }
    }

    for finding in &outcome.findings {
        for standard in rules::standards_for(&finding.rule_id) {
            all_standards.insert(standard);
            standard_findings
                .entry(standard)
                .or_default()
                .push(ComplianceFinding {
                    rule_id: finding.rule_id.clone(),
                    short_id: finding.short_id.clone(),
                    message: first_line(&finding.message).to_string(),
                    path: finding.location.path.display().to_string(),
                    line: finding.location.line,
                });
        }
    }

    let mut output = String::new();
    output.push_str("# Cryptographic Compliance Matrix\n\n");
    output.push_str("| Standard | Status | Findings |\n");
    output.push_str("|----------|--------|----------|\n");

    let empty: Vec<ComplianceFinding> = Vec::new();
    for standard in &all_standards {
        let findings = standard_findings.get(standard).unwrap_or(&empty);
        let status = if findings.is_empty() { "pass" } else { "fail" };
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            standard,
            status,
            findings.len()
        ));
    }

    for standard in &all_standards {
        let findings = standard_findings.get(standard).unwrap_or(&empty);
        if findings.is_empty() {
            continue;
        }
        output.push_str(&format!("\n## {}\n\n", standard));
        for finding in findings {
            output.push_str(&format!(
                "- `{}` / `{}` — {} (`{}:{}`)\n",
                finding.rule_id, finding.short_id, finding.message, finding.path, finding.line
            ));
        }
    }

    output
}

struct ComplianceFinding {
    rule_id: String,
    short_id: String,
    message: String,
    path: String,
    line: usize,
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or(text)
}
