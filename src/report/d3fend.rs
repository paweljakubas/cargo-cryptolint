use crate::engine::ScanOutcome;

/// Renders a Markdown matrix mapping findings to offensive MITRE techniques and
/// defensive D3FEND techniques.
pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();
    output.push_str("# D3FEND Countermeasure Matrix\n\n");

    if outcome.findings.is_empty() {
        output.push_str("No active findings.\n");
        return output;
    }

    output.push_str("| Finding | Rule | MITRE ATT&CK | D3FEND |\n");
    output.push_str("|---|---|---|---|\n");

    for finding in &outcome.findings {
        output.push_str(&format!(
            "| `{}:{}` | `{}` | {} | {} |\n",
            finding.location.path.display(),
            finding.location.line,
            finding.rule_id,
            finding.mitre_techniques.join(", "),
            if finding.d3fend_techniques.is_empty() {
                "—".to_string()
            } else {
                finding.d3fend_techniques.join(", ")
            }
        ));
    }

    output.push_str("\n## Technique reference\n\n");
    output.push_str("- **D3-MENCR** — Message Encryption\n");
    output.push_str("- **D3-FE** — File Encryption\n");
    output.push_str("- **D3-MAN** — Manual Analysis / Hunt\n");
    output.push_str("- **D3-CP** — Code Profiler / Instrumentation\n");
    output.push_str("- **D3-SU** — Software Update\n");

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Severity};

    #[test]
    fn renders_matrix() {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.severity = Severity::Deny;
        finding.mitre_techniques = vec!["T1550".to_string()];
        finding.d3fend_techniques = vec!["D3-SU".to_string()];

        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![finding],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };

        let output = render(&outcome);
        assert!(output.contains("# D3FEND Countermeasure Matrix"));
        assert!(output.contains("weak-hash/md5"));
        assert!(output.contains("D3-SU"));
        assert!(output.contains("T1550"));
    }
}
