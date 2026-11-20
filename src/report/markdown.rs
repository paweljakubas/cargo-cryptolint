use std::collections::HashMap;

use crate::engine::ScanOutcome;
use crate::finding::Severity;

pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();

    output.push_str("# cargo-cryptolint report\n\n");

    // Summary
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for finding in &outcome.findings {
        *counts.entry(severity_label(finding.severity)).or_insert(0) += 1;
    }
    output.push_str("## Summary\n\n");
    output.push_str("| Severity | Count |\n|---|---:|\n");
    for label in ["error", "warning", "note"] {
        let count = counts.get(label).copied().unwrap_or(0);
        output.push_str(&format!("| {label} | {count} |\n"));
    }
    output.push_str(&format!(
        "\nScanned {} files, parsed {}, {} parse errors.\n",
        outcome.files_scanned, outcome.parsed, outcome.parse_errors
    ));
    if !outcome.allowed.is_empty() {
        output.push_str(&format!(
            "{} finding(s) allowed by policy.\n",
            outcome.allowed.len()
        ));
    }
    if !outcome.suppressed.is_empty() {
        output.push_str(&format!(
            "{} finding(s) suppressed by annotation.\n",
            outcome.suppressed.len()
        ));
    }
    if !outcome.baselined.is_empty() {
        output.push_str(&format!(
            "{} finding(s) baselined.\n",
            outcome.baselined.len()
        ));
    }
    if !outcome.resolved.is_empty() {
        output.push_str(&format!(
            "{} baseline fingerprint(s) no longer present.\n",
            outcome.resolved.len()
        ));
    }

    if outcome.findings.is_empty() {
        output.push_str("\nNo findings.\n");
    } else {
        let mut groups: Vec<(String, Vec<&crate::finding::Finding>)> = Vec::new();
        for finding in &outcome.findings {
            if let Some((_, items)) = groups.iter_mut().find(|(rule, _)| rule == &finding.rule_id) {
                items.push(finding);
            } else {
                groups.push((finding.rule_id.clone(), vec![finding]));
            }
        }

        output.push_str("\n## Findings by rule\n\n");
        output.push_str("| Rule | Findings |\n|---|---:|\n");
        for (rule_id, findings) in &groups {
            output.push_str(&format!("| `{rule_id}` | {} |\n", findings.len()));
        }

        output.push_str("\n## Findings\n\n");
        for (rule_id, findings) in groups {
            output.push_str(&format!(
                "### `{rule_id}` ({} finding{})\n",
                findings.len(),
                if findings.len() == 1 { "" } else { "s" }
            ));
            for finding in findings {
                output.push_str("\n---\n\n");
                output.push_str(&format!(
                    "#### `[{}]` {}\n\n",
                    severity_label(finding.severity),
                    finding.message
                ));
                output.push_str(&format!(
                    "- **Location:** `{}:{}:{}`\n",
                    finding.location.path.display(),
                    finding.location.line,
                    finding.location.column
                ));
                output.push_str(&format!(
                    "- **Rule:** `{}` (`{}`)\n",
                    finding.rule_id, finding.short_id
                ));
                if let Some(cwe) = &finding.cwe {
                    output.push_str(&format!("- **CWE:** {cwe}\n"));
                }
                output.push_str(&format!("- **Confidence:** {}\n", finding.confidence));
                output.push_str(&format!("- **Attack:** {}\n", finding.attack));
                output.push_str(&format!("- **Help:** {}\n", finding.help));
                output.push_str(&format!("- **Fingerprint:** `{}`\n", finding.fingerprint));
                if !finding.references.is_empty() {
                    output.push_str("- **References:** ");
                    output.push_str(&finding.references.join(", "));
                    output.push('\n');
                }
                if !finding.snippet.is_empty() {
                    output.push_str("\n**Snippet:**\n\n```rust\n");
                    output.push_str(&finding.snippet);
                    if !finding.snippet.ends_with('\n') {
                        output.push('\n');
                    }
                    output.push_str("```\n");
                }
                if let Some(fix) = &finding.ai_fix {
                    output.push_str("\n**AI fix:**\n\n```rust\n");
                    output.push_str(fix);
                    if !fix.ends_with('\n') {
                        output.push('\n');
                    }
                    output.push_str("```\n");
                }
                if let Some(explanation) = &finding.ai_explanation {
                    output.push_str(&format!("\n**AI explanation:** {}\n", explanation));
                }
            }
            output.push('\n');
        }
    }

    if !outcome.baselined.is_empty() {
        output.push_str("\n## Baselined findings\n\n");
        output.push_str("| Rule | Location | Fingerprint |\n|---|---|---|\n");
        for finding in &outcome.baselined {
            output.push_str(&format!(
                "| `{}` | `{}:{}:{}` | `{}` |\n",
                finding.rule_id,
                finding.location.path.display(),
                finding.location.line,
                finding.location.column,
                finding.fingerprint
            ));
        }
    }

    if !outcome.resolved.is_empty() {
        output.push_str("\n## Resolved baseline findings\n\n");
        for fingerprint in &outcome.resolved {
            output.push_str(&format!("- `{}`\n", fingerprint));
        }
    }

    output
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Deny => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}
