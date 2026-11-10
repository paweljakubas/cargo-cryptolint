use crate::engine::ScanOutcome;
use crate::finding::Severity;

pub fn render(outcome: &ScanOutcome) -> String {
    let mut output = String::new();
    output.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    output.push_str("<testsuites>\n");

    let tests = outcome.findings.len();
    let failures = outcome
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Deny)
        .count();

    output.push_str(&format!(
        "  <testsuite name=\"cargo-cryptolint\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">\n"
    ));

    for finding in &outcome.findings {
        let path = finding.location.path.to_string_lossy();
        let name = if finding.short_id.is_empty() {
            escape_xml(&finding.rule_id)
        } else {
            format!(
                "{} ({})",
                escape_xml(&finding.rule_id),
                escape_xml(&finding.short_id)
            )
        };

        output.push_str(&format!(
            "    <testcase classname=\"{}\" name=\"{name}\">\n",
            escape_xml(&path)
        ));

        if finding.severity == Severity::Deny {
            let message = escape_xml(&finding.message);
            let cwe = finding.cwe.as_deref().unwrap_or("n/a");
            let details = format!(
                "{}:{}:{}\n{}\n\ncwe: {}\nattack: {}\nhelp: {}\nrefs: {}\nfingerprint: {}",
                escape_xml(&path),
                finding.location.line,
                finding.location.column,
                escape_xml(&finding.message),
                escape_xml(cwe),
                escape_xml(&finding.attack),
                escape_xml(&finding.help),
                escape_xml(&finding.references.join(", ")),
                escape_xml(&finding.fingerprint)
            );
            output.push_str(&format!(
                "      <failure message=\"{message}\" type=\"{}\">{}</failure>\n",
                format!("{:?}", finding.severity).to_lowercase(),
                escape_xml(&details)
            ));
        }

        output.push_str("    </testcase>\n");
    }

    output.push_str("  </testsuite>\n");
    output.push_str("</testsuites>\n");

    output
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
