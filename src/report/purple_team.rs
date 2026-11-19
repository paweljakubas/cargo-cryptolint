use crate::engine::ScanOutcome;
use crate::finding::Finding;

pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();
    output.push_str("# Purple-Team Cryptography Playbook\n\n");

    if outcome.findings.is_empty() {
        output.push_str("No active findings.\n");
        return output;
    }

    output.push_str("This playbook pairs every offensive finding with a defensive detection ");
    output
        .push_str("and a validation step so red and blue teams can exercise the same control.\n\n");

    for (index, finding) in outcome.findings.iter().enumerate() {
        output.push_str(&format!("## Play {}: `{}`\n\n", index + 1, finding.rule_id));
        output.push_str(&format!("- **Severity:** {}\n", finding.severity));
        output.push_str(&format!(
            "- **Location:** `{}:{}:{}`\n",
            finding.location.path.display(),
            finding.location.line,
            finding.location.column
        ));
        output.push_str(&format!(
            "- **MITRE ATT&CK:** {}\n",
            finding.mitre_techniques.join(", ")
        ));
        if !finding.d3fend_techniques.is_empty() {
            output.push_str(&format!(
                "- **D3FEND:** {}\n",
                finding.d3fend_techniques.join(", ")
            ));
        }
        output.push('\n');

        output.push_str("### Red step\n\n");
        output.push_str(&format!("{}\n\n", finding.red_team_procedure));

        output.push_str("### Blue step\n\n");
        output.push_str(&format!("{}\n", blue_step(finding)));

        output.push_str("### Expected telemetry\n\n");
        output.push_str(&expected_telemetry(finding));
        output.push('\n');

        output.push_str("### Validation\n\n");
        output.push_str(&validation(finding));
        output.push('\n');
    }

    output
}

fn blue_step(finding: &Finding) -> String {
    let mut step = finding.blue_team_recommendation.clone();
    if !finding.d3fend_techniques.is_empty() {
        step.push_str(&format!(
            " Map the finding to D3FEND controls {}.",
            finding.d3fend_techniques.join(", ")
        ));
    }
    step
}

fn expected_telemetry(finding: &Finding) -> String {
    let mut sources = Vec::new();
    for technique in &finding.mitre_techniques {
        for source in log_sources_for(technique) {
            sources.push(format!(
                "- {}: watch for `{}` activity",
                source, finding.rule_id
            ));
        }
    }
    if sources.is_empty() {
        sources.push(format!(
            "- Application logs: correlate `{}` events with file path `{}`",
            finding.rule_id,
            finding.location.path.display()
        ));
    }
    sources.dedup();
    sources.join("\n")
}

fn validation(finding: &Finding) -> String {
    format!(
        "Trigger the red step in a controlled environment and confirm the blue step produces an alert. The alert should reference `{}` or the file `{}`. If the detection does not fire, tune the rule or add the missing log source.",
        finding.rule_id,
        finding.location.path.display()
    )
}

fn log_sources_for(technique: &str) -> Vec<&'static str> {
    match technique {
        "T1550" | "T1565" => vec![
            "CI build logs",
            "artifact signing logs",
            "package manager audit logs",
        ],
        "T1573.001" | "T1027.013" | "T1486" => vec![
            "Application logs",
            "network flow logs",
            "TLS inspection logs",
        ],
        "T1552.004" | "T1003" | "T1120" => vec![
            "Process memory dumps",
            "key-management audit logs",
            "HSM logs",
        ],
        "T1071" => vec!["Proxy logs", "TLS handshake logs", "SIEM correlation rules"],
        "T1195.001" | "T1588.002" | "T1213" => vec![
            "Dependency lockfile commits",
            "SBOM generation logs",
            "cargo-deny CI output",
        ],
        "T1592" => vec!["Crypto inventory scans", "PQC readiness reports"],
        "T1110" => vec!["Authentication failure logs", "KDF parameter audit logs"],
        _ => vec!["Application logs", "CI pipeline logs"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Severity};

    #[test]
    fn renders_playbook() {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.severity = Severity::Deny;
        finding.red_team_procedure = "Craft a collision.".to_string();
        finding.blue_team_recommendation = "Alert on MD5.".to_string();
        finding.mitre_techniques = vec!["T1550".to_string()];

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
        assert!(output.contains("# Purple-Team Cryptography Playbook"));
        assert!(output.contains("Red step"));
        assert!(output.contains("Blue step"));
        assert!(output.contains("Expected telemetry"));
        assert!(output.contains("Validation"));
    }
}
