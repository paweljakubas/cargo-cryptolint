use crate::finding::{Finding, Severity};

pub fn render(findings: &[Finding], allowed: &[Finding]) -> String {
    let mut output = String::new();

    if findings.is_empty() && allowed.is_empty() {
        output.push_str("no findings\n");
        return output;
    }

    for finding in findings {
        render_finding(finding, &mut output, false);
    }

    if !allowed.is_empty() {
        output.push_str("\nAllowed by policy\n");
        output.push_str("==================\n");
        for finding in allowed {
            render_finding(finding, &mut output, true);
        }
    }

    let deny = count(findings, Severity::Deny);
    let warn = count(findings, Severity::Warn);
    let info = count(findings, Severity::Info);

    output.push_str(&format!(
        "{} finding(s): {} deny, {} warn, {} info",
        findings.len(),
        deny,
        warn,
        info
    ));

    if !allowed.is_empty() {
        output.push_str(&format!("; {} allowed by policy", allowed.len()));
    }

    output.push('\n');

    output
}

fn render_finding(finding: &Finding, output: &mut String, is_allowed: bool) {
    let label = if is_allowed {
        "allowed"
    } else {
        finding.severity.cli_label()
    };

    output.push_str(&format!(
        "{}[{}]: {}\n",
        label, finding.rule_id, finding.message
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

    if let Some(reason) = &finding.allow_reason {
        output.push_str(&format!("     = allow reason: {reason}\n"));
    }
    if let Some(ticket) = &finding.allow_ticket {
        output.push_str(&format!("     = allow ticket: {ticket}\n"));
    }
    if let Some(expires) = &finding.allow_expires {
        output.push_str(&format!("     = allow expires: {expires}\n"));
    }

    output.push_str(&format!("     = fingerprint: {}\n\n", finding.fingerprint));
}

fn count(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}
