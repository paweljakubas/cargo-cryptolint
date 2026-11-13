use std::collections::HashSet;
use std::path::Path;

use crate::engine::ScanOutcome;
use crate::finding::Finding;

pub struct Verification {
    pub fixed: Vec<String>,
    pub remaining: Vec<String>,
    pub new: Vec<String>,
}

pub fn verify(outcome: &ScanOutcome, baseline_path: &Path) -> anyhow::Result<Verification> {
    let baseline = crate::baseline::load_fingerprints(baseline_path)?;
    let active: HashSet<String> = outcome
        .findings
        .iter()
        .map(|finding| finding.fingerprint.clone())
        .collect();

    let mut fixed = Vec::new();
    let mut remaining = Vec::new();
    for fingerprint in baseline {
        if active.contains(&fingerprint) {
            remaining.push(fingerprint);
        } else {
            fixed.push(fingerprint);
        }
    }

    let mut new = Vec::new();
    let baseline_set: HashSet<String> = fixed
        .iter()
        .chain(remaining.iter())
        .cloned()
        .collect();
    for finding in &outcome.findings {
        if !baseline_set.contains(&finding.fingerprint) {
            new.push(finding.fingerprint.clone());
        }
    }

    Ok(Verification {
        fixed,
        remaining,
        new,
    })
}

pub fn render(verification: &Verification, findings: &[Finding]) -> String {
    let mut output = String::new();
    output.push_str("# Fix Verification Report\n\n");
    output.push_str(&format!(
        "| Status | Count |\n|---|---:|\n| fixed | {} |\n| remaining | {} |\n| new | {} |\n\n",
        verification.fixed.len(),
        verification.remaining.len(),
        verification.new.len()
    ));

    if !verification.fixed.is_empty() {
        output.push_str("## Fixed baseline fingerprints\n\n");
        for fingerprint in &verification.fixed {
            output.push_str(&format!("- `{fingerprint}`\n"));
        }
        output.push('\n');
    }

    if !verification.remaining.is_empty() {
        output.push_str("## Remaining baseline fingerprints\n\n");
        for fingerprint in &verification.remaining {
            if let Some(finding) = findings.iter().find(|f| f.fingerprint == *fingerprint) {
                output.push_str(&format!(
                    "- `{fingerprint}` — `{}` at `{}:{}`\n",
                    finding.rule_id,
                    finding.location.path.display(),
                    finding.location.line
                ));
            } else {
                output.push_str(&format!("- `{fingerprint}`\n"));
            }
        }
        output.push('\n');
    }

    if !verification.new.is_empty() {
        output.push_str("## New findings not in baseline\n\n");
        for fingerprint in &verification.new {
            if let Some(finding) = findings.iter().find(|f| f.fingerprint == *fingerprint) {
                output.push_str(&format!(
                    "- `{fingerprint}` — `{}` at `{}:{}`\n",
                    finding.rule_id,
                    finding.location.path.display(),
                    finding.location.line
                ));
            } else {
                output.push_str(&format!("- `{fingerprint}`\n"));
            }
        }
        output.push('\n');
    }

    if verification.remaining.is_empty() {
        output.push_str("All baseline fingerprints are fixed.\n");
    } else {
        output.push_str(&format!(
            "{} baseline fingerprint(s) remain active.\n",
            verification.remaining.len()
        ));
    }

    output
}
