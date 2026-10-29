use crate::finding::{Finding, Severity};

pub fn render(findings: &[Finding]) -> String {
    let mut output = String::new();

    for finding in findings {
        output.push_str(&format!(
            "{}[{}]: {}\n",
            finding.severity.cli_label(),
            finding.rule_id,
            finding.message
        ));
        output.push_str(&format!(
            "  --> {}:{}:{}\n",
            finding.location.path.display(),
            finding.location.line,
            finding.location.column
        ));
        output.push_str("   |\n");

        for (offset, line) in finding.snippet.lines().enumerate() {
            output.push_str(&format!("{:>4} | {line}\n", finding.location.line + offset));
        }

        let first_line = finding.snippet.lines().next().unwrap_or("");
        let start_column = finding.location.column.saturating_sub(1);
        let width = if finding.location.end_line == finding.location.line {
            finding
                .location
                .end_column
                .saturating_sub(finding.location.column)
                .max(1)
        } else {
            first_line
                .chars()
                .count()
                .saturating_sub(start_column)
                .max(1)
        };

        output.push_str(&format!(
            "     | {}{}\n",
            " ".repeat(start_column),
            "^".repeat(width)
        ));
        output.push_str("     |\n");
        output.push_str(&format!("     = attack: {}\n", finding.attack));
        output.push_str(&format!("     = help: {}\n", finding.help));

        if !finding.references.is_empty() {
            output.push_str(&format!("     = refs: {}\n", finding.references.join(", ")));
        }

        output.push_str(&format!("     = fingerprint: {}\n\n", finding.fingerprint));
    }

    if findings.is_empty() {
        output.push_str("no findings\n");
        return output;
    }

    let deny = count(findings, Severity::Deny);
    let warn = count(findings, Severity::Warn);
    let info = count(findings, Severity::Info);

    output.push_str(&format!(
        "{} finding(s): {} deny, {} warn, {} info\n",
        findings.len(),
        deny,
        warn,
        info
    ));

    output
}

fn count(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}
