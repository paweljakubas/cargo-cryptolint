use crate::finding::{Finding, Severity};

pub fn render(
    findings: &[Finding],
    allowed: &[Finding],
    suppressed: &[Finding],
    baselined: &[Finding],
    resolved: &[String],
) -> String {
    let mut output = String::new();

    if findings.is_empty()
        && allowed.is_empty()
        && suppressed.is_empty()
        && baselined.is_empty()
        && resolved.is_empty()
    {
        output.push_str("no findings\n");
        return output;
    }

    for finding in findings {
        render_finding(finding, &mut output, false, false);
    }

    if !allowed.is_empty() {
        output.push_str("\nAllowed by policy\n");
        output.push_str("==================\n");
        for finding in allowed {
            render_finding(finding, &mut output, true, false);
        }
    }

    if !suppressed.is_empty() {
        output.push_str("\nSuppressed by inline annotation\n");
        output.push_str("=================================\n");
        for finding in suppressed {
            render_finding(finding, &mut output, false, true);
        }
    }

    if !baselined.is_empty() {
        output.push_str("\nBaselined findings\n");
        output.push_str("==================\n");
        for finding in baselined {
            render_finding(finding, &mut output, false, false);
        }
    }

    if !resolved.is_empty() {
        output.push_str("\nResolved baseline findings\n");
        output.push_str("==========================\n");
        for fingerprint in resolved {
            output.push_str(&format!("resolved: {fingerprint}\n"));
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
    if !suppressed.is_empty() {
        output.push_str(&format!(
            "; {} suppressed by inline annotation",
            suppressed.len()
        ));
    }
    if !baselined.is_empty() {
        output.push_str(&format!("; {} baselined", baselined.len()));
    }
    if !resolved.is_empty() {
        output.push_str(&format!("; {} resolved", resolved.len()));
    }

    output.push('\n');

    output
}

fn render_finding(finding: &Finding, output: &mut String, is_allowed: bool, is_suppressed: bool) {
    let label = if is_allowed {
        "allowed"
    } else if is_suppressed {
        "suppressed"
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

    if let Some(cwe) = &finding.cwe {
        output.push_str(&format!("     = cwe: {cwe}\n"));
    }

    if !finding.exploit_scenario.is_empty() {
        output.push_str(&format!(
            "     = exploit scenario: {}\n",
            finding.exploit_scenario
        ));
    }

    if !finding.mitre_techniques.is_empty() {
        output.push_str(&format!(
            "     = mitre: {}\n",
            finding.mitre_techniques.join(", ")
        ));
    }

    if !finding.sparta_techniques.is_empty() {
        output.push_str(&format!(
            "     = sparta: {}\n",
            finding.sparta_techniques.join(", ")
        ));
    }

    if !finding.d3fend_techniques.is_empty() {
        output.push_str(&format!(
            "     = d3fend: {}\n",
            finding.d3fend_techniques.join(", ")
        ));
    }

    if !finding.red_team_procedure.is_empty() {
        output.push_str(&format!(
            "     = red-team procedure: {}\n",
            finding.red_team_procedure
        ));
    }

    if !finding.kev_cves.is_empty() {
        output.push_str(&format!("     = kev: {}\n", finding.kev_cves.join(", ")));
    }

    if let Some(epss) = finding.epss_score {
        output.push_str(&format!("     = epss: {epss:.4}\n"));
    }

    if !finding.cvss_vector.is_empty() {
        output.push_str(&format!(
            "     = cvss: {} {}\n",
            finding.cvss_score, finding.cvss_vector
        ));
    }

    if !finding.blue_team_recommendation.is_empty() {
        output.push_str(&format!(
            "     = blue-team: {}\n",
            finding.blue_team_recommendation
        ));
    }

    if !finding.sdlc_recommendation.is_empty() {
        output.push_str(&format!("     = sdlc: {}\n", finding.sdlc_recommendation));
    }

    if let Some(profile) = &finding.threat_actor_profile {
        output.push_str(&format!("     = threat actor profile: {profile}\n"));
        output.push_str(&format!(
            "     = threat actor score: {}\n",
            finding.threat_actor_score
        ));
    }

    if let Some(explanation) = &finding.ai_explanation {
        output.push_str(&format!("     = ai-explanation: {explanation}\n"));
    }

    if let Some(fix) = &finding.ai_fix {
        output.push_str("     = ai-fix:\n");
        for line in fix.lines() {
            output.push_str(&format!("     |   {line}\n"));
        }
    }

    if let Some(note) = &finding.auditor_note {
        output.push_str(&format!("     = auditor status: {}\n", note.status));
        output.push_str("     = auditor note:\n");
        for line in note.note.lines() {
            output.push_str(&format!("     |   {line}\n"));
        }
    }

    output.push_str(&format!(
        "     = confidence: {}\n",
        confidence_label(finding.confidence)
    ));

    if !finding.short_id.is_empty() {
        output.push_str(&format!("     = short id: {}\n", finding.short_id));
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
    if is_suppressed {
        if let Some(kind) = &finding.suppression_kind {
            output.push_str(&format!("     = suppression kind: {kind}\n"));
        }
        if let Some(justification) = &finding.suppression_justification {
            output.push_str(&format!(
                "     = suppression justification: {justification}\n"
            ));
        }
    }

    output.push_str(&format!("     = fingerprint: {}\n\n", finding.fingerprint));
}

fn count(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

fn confidence_label(confidence: crate::finding::Confidence) -> &'static str {
    match confidence {
        crate::finding::Confidence::Low => "low",
        crate::finding::Confidence::Medium => "medium",
        crate::finding::Confidence::High => "high",
    }
}
