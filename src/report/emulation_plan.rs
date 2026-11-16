use crate::engine::ScanOutcome;

/// Renders an adversary emulation plan in YAML (CTID/Atomic style).
pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();
    output.push_str("adversary_emulation_plan:\n");
    output.push_str("  objective: |\n");
    output.push_str("    Demonstrate and validate exploitation paths for the cryptographic\n");
    output.push_str("    weaknesses identified by cargo-cryptolint.\n");
    output.push_str("  source_tool: cargo-cryptolint\n");
    output.push_str(&format!(
        "  source_version: {}\n",
        env!("CARGO_PKG_VERSION")
    ));
    output.push_str(&format!("  finding_count: {}\n", outcome.findings.len()));

    if outcome.findings.is_empty() {
        output.push_str("  ttps: []\n");
        return output;
    }

    output.push_str("  ttps:\n");
    for (index, finding) in outcome.findings.iter().enumerate() {
        output.push_str(&format!("    - id: TTP-{index:03}\n"));
        output.push_str(&format!(
            "      rule: {}\n",
            yaml_string(&finding.rule_id)
        ));
        output.push_str(&format!(
            "      short_id: {}\n",
            yaml_string(&finding.short_id)
        ));
        output.push_str(&format!(
            "      location: \"{}:{}\"\n",
            finding.location.path.display(),
            finding.location.line
        ));
        output.push_str("      mitre_techniques:\n");
        for technique in &finding.mitre_techniques {
            output.push_str(&format!("        - {}\n", yaml_string(technique)));
        }
        output.push_str("      procedure: |\n");
        for line in finding.red_team_procedure.lines() {
            output.push_str(&format!("        {line}\n"));
        }
        output.push_str("      expected_artifacts:\n");
        output.push_str("        - process creation logs containing the target binary\n");
        output.push_str("        - memory dumps or core files if secret material is targeted\n");
        output.push_str("        - network captures if the weakness is protocol or TLS related\n");
        output.push_str("        - CI/build logs showing use of the weak primitive\n");
    }

    output
}

fn yaml_string(value: &str) -> String {
    if value.contains(':') || value.contains('\n') || value.contains('"') {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Severity};

    #[test]
    fn renders_yaml_plan() {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.short_id = "CR001".to_string();
        finding.severity = Severity::Deny;
        finding.mitre_techniques = vec!["T1550".to_string()];
        finding.red_team_procedure = "Craft a collision.".to_string();

        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![finding],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };

        let output = render(&outcome);
        assert!(output.contains("adversary_emulation_plan:"));
        assert!(output.contains("ttps:"));
        assert!(output.contains("TTP-000"));
        assert!(output.contains("weak-hash/md5"));
        assert!(output.contains("Craft a collision."));
    }
}
