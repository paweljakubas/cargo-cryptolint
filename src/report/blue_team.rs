use std::collections::BTreeMap;

use crate::engine::ScanOutcome;
use crate::finding::Finding;

pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();
    output.push_str("# Blue-Team Cryptographic Detection Report\n\n");
    output.push_str("This report groups findings by MITRE ATT&CK technique and translates each ");
    output.push_str("weakness into detection recommendations, log sources, and tuning notes.\n\n");

    if outcome.findings.is_empty() {
        output.push_str("No active findings.\n");
        return output;
    }

    let mut by_technique: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for finding in &outcome.findings {
        for technique in &finding.mitre_techniques {
            by_technique
                .entry(technique.clone())
                .or_default()
                .push(finding);
        }
    }

    output.push_str("## Summary\n\n");
    output.push_str("| MITRE Technique | Findings |\n|---|---:|\n");
    for (technique, findings) in &by_technique {
        output.push_str(&format!("| {technique} | {} |\n", findings.len()));
    }
    output.push('\n');

    for (technique, findings) in &by_technique {
        output.push_str(&format!("## {technique}\n\n"));
        output.push_str(&format!(
            "**Detection focus:** {focus}\n\n",
            focus = focus_for(technique)
        ));
        output.push_str("### Log sources\n\n");
        for source in log_sources_for(technique) {
            output.push_str(&format!("- {source}\n"));
        }
        output.push_str("\n### Findings\n\n");
        for finding in findings {
            output.push_str(&format!(
                "- `{}` (`{}`) — {} at `{}:{}`\n",
                finding.rule_id,
                finding.short_id,
                finding.message,
                finding.location.path.display(),
                finding.location.line
            ));
            output.push_str(&format!(
                "  - **Exploit scenario:** {}\n",
                finding.exploit_scenario
            ));
            output.push_str(&format!(
                "  - **Blue-team action:** {}\n",
                finding.blue_team_recommendation
            ));
            output.push_str(&format!(
                "  - **CVSS:** {} {}\n",
                finding.cvss_score, finding.cvss_vector
            ));
        }
        output.push_str("\n### Tuning notes\n\n");
        output.push_str(&format!("{}\n\n", tuning_for(technique)));
    }

    output.push_str("## Response playbook summary\n\n");
    output.push_str("1. Ingest the Sigma rules generated with `--format sigma` into your SIEM.\n");
    output.push_str("2. Prioritize `deny` findings with CVSS scores above 7.0.\n");
    output.push_str(
        "3. Correlate detections by file path and rule family to identify clusters of weakness.\n",
    );
    output.push_str("4. Track remediation in the asset inventory and re-scan after fixes.\n");

    output
}

fn focus_for(technique: &str) -> &'static str {
    match technique {
        "T1550" => {
            "Forged credentials, certificates, or signatures relying on weak hashes or RSA padding."
        }
        "T1565" => "Integrity violations caused by collision-prone hash algorithms.",
        "T1573.001" => "Weak symmetric ciphers or static nonces in encrypted channels.",
        "T1027.013" => "Obfuscation attempts using weak or broken encryption.",
        "T1552.004" => {
            "Private key or nonce recovery from weak randomness, short keys, or unsafe curves."
        }
        "T1003" => "Credential dumping aided by secrets left in memory.",
        "T1120" => "Peripheral or runtime access to weak random material.",
        "T1486" => "Data-impact encryption exploiting nonce reuse or weak ciphers.",
        "T1071" => "Exfiltration or C2 over channels protected by weak TLS or exposed secrets.",
        "T1195.001" => "Supply-chain compromise via vulnerable or deprecated dependencies.",
        "T1588.002" => "Adversary acquisition of tools flagged by the import blocklist.",
        "T1213" => "Information-repository exposure from missing SBOM metadata.",
        "T1592" => {
            "Host information gathering enabled by quantum-vulnerable or misconfigured crypto."
        }
        "T1110" => "Password brute-forcing enabled by weak KDF parameters.",
        _ => "Monitor for the cryptographic anti-patterns associated with this technique.",
    }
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

fn tuning_for(technique: &str) -> &'static str {
    match technique {
        "T1550" | "T1565" => {
            "Reduce false positives by excluding test fixtures and legacy artifact verification paths."
        }
        "T1573.001" | "T1027.013" => {
            "Filter out known-good cipher suites and focus on ECB mode or static IV/nonce usage."
        }
        "T1552.004" => {
            "Tune memory-dump alerts to production binaries only; staging builds are noisy."
        }
        "T1003" => {
            "Suppress findings from short-lived test secrets but alert on production key material."
        }
        "T1195.001" => "Allowlist internal crates and alert only on new advisory severities.",
        _ => "Start with high-confidence findings and expand coverage after baseline noise review.",
    }
}
