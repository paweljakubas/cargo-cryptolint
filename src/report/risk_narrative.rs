use std::collections::BTreeSet;

use crate::engine::ScanOutcome;
use crate::report::{attack_graph, purple_metrics};

/// Generates a short executive risk narrative for inclusion in attestation and
/// audit-package summaries.
pub fn render(outcome: &ScanOutcome) -> String {
    let metrics = purple_metrics::compute(outcome);
    let chain = attack_graph::longest_chain(&outcome.findings);

    let mut output = String::new();
    output.push_str("## Purple-team risk narrative\n\n");

    if outcome.findings.is_empty() {
        output.push_str("No active cryptographic findings were identified. ");
        output.push_str("The current posture supports a low-risk attestation.\n");
        return output;
    }

    // Highest-impact chain.
    output.push_str("### Highest-impact attack chain\n\n");
    if chain.len() >= 2 {
        output.push_str(&format!(
            "The longest observed chain is: **{}**. ",
            chain.join(" -> ")
        ));
        output.push_str(
            "This sequence shows how a code-level weakness can enable a broader compromise.\n",
        );
    } else {
        let top = outcome
            .findings
            .iter()
            .max_by(|a, b| {
                a.cvss_score
                    .partial_cmp(&b.cvss_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|f| f.rule_id.clone())
            .unwrap_or_else(|| "unknown".to_string());
        output.push_str(&format!(
            "The highest-impact standalone finding is `{top}`. No multi-step chains were observed.\n"
        ));
    }

    // Most likely threat actor.
    output.push_str("\n### Most likely threat actor\n\n");
    let actor = most_likely_actor(outcome);
    output.push_str(&format!(
        "The findings are most consistent with the **{actor}** profile. "
    ));
    output.push_str("Prioritize remediation and detection engineering around the techniques this actor favors.\n");

    // Top control gaps.
    output.push_str("\n### Top control gaps\n\n");
    let gaps = control_gaps(outcome);
    if gaps.is_empty() {
        output.push_str("All mapped ATT&CK techniques have detection coverage.\n");
    } else {
        output.push_str("The following MITRE ATT&CK techniques lack detection rules and should be addressed first:\n\n");
        for gap in &gaps {
            output.push_str(&format!("- `{}`\n", gap));
        }
    }

    output.push_str(&format!(
        "\n**Coverage summary:** {} mapped techniques, {} with detection rules ({:.1}%). ",
        metrics.mapped_techniques,
        metrics.techniques_with_detection_rules,
        metrics.detection_coverage_percent
    ));
    output.push_str(&format!(
        "**Known exploited CVEs observed:** {}.\n",
        metrics.kev_count
    ));

    output
}

fn most_likely_actor(outcome: &ScanOutcome) -> String {
    // If a threat-actor profile was explicitly applied, reuse it for the narrative.
    if let Some(profile) = outcome
        .findings
        .iter()
        .find_map(|f| f.threat_actor_profile.as_deref())
    {
        return match profile {
            "ransomware" => "ransomware".to_string(),
            "apt" => "APT".to_string(),
            "insider" => "insider".to_string(),
            "supply-chain" => "supply-chain".to_string(),
            _ => profile.to_string(),
        };
    }

    let mut supply_chain = 0usize;
    let mut hardcoded = 0usize;
    let mut impact = 0usize;
    let mut credential = 0usize;

    for finding in &outcome.findings {
        if finding.rule_id.starts_with("supply-chain") {
            supply_chain += 1;
        }
        if finding.rule_id.contains("hardcoded-secret") {
            hardcoded += 1;
        }
        for technique in &finding.mitre_techniques {
            match technique.as_str() {
                "T1486" | "T1565" => impact += 1,
                "T1552.004" | "T1003" | "T1550" => credential += 1,
                _ => {}
            }
        }
    }

    if supply_chain >= hardcoded && supply_chain >= impact && supply_chain >= credential {
        "supply-chain".to_string()
    } else if hardcoded >= impact && hardcoded >= credential {
        "insider".to_string()
    } else if impact >= credential {
        "ransomware".to_string()
    } else {
        "APT".to_string()
    }
}

fn control_gaps(outcome: &ScanOutcome) -> Vec<String> {
    let mut uncovered: BTreeSet<String> = BTreeSet::new();
    for finding in &outcome.findings {
        if finding.blue_team_recommendation.is_empty() {
            for technique in &finding.mitre_techniques {
                uncovered.insert(technique.clone());
            }
        }
    }
    uncovered.into_iter().take(5).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Severity};

    #[test]
    fn narrative_for_empty_outcome() {
        let outcome = ScanOutcome {
            files_scanned: 0,
            parsed: 0,
            parse_errors: 0,
            findings: vec![],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let output = render(&outcome);
        assert!(output.contains("Purple-team risk narrative"));
        assert!(output.contains("No active cryptographic findings"));
    }

    #[test]
    fn narrative_includes_actor_and_gaps() {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.severity = Severity::Deny;
        finding.mitre_techniques = vec!["T1550".to_string()];
        finding.blue_team_recommendation = "Alert on MD5.".to_string();
        finding.cvss_score = 7.5;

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
        assert!(output.contains("Most likely threat actor"));
        assert!(output.contains("Top control gaps"));
    }
}
