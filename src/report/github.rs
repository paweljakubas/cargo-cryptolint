use crate::engine::ScanOutcome;
use crate::finding::Severity;

pub fn render(outcome: &ScanOutcome) -> String {
    let mut lines = Vec::new();

    for finding in &outcome.findings {
        if finding.allowed || finding.suppressed {
            continue;
        }

        let level = match finding.severity {
            Severity::Deny => "error",
            Severity::Warn => "warning",
            Severity::Info => "notice",
        };

        let path = finding.location.path.to_string_lossy();
        let line = finding.location.line;
        let end_line = finding.location.end_line;
        let column = finding.location.column;
        let end_column = finding.location.end_column;
        let rule = &finding.rule_id;
        let message = escape(&finding.message);

        lines.push(format!(
            "::{level} file={path},line={line},endLine={end_line},col={column},endColumn={end_column},title={rule}::{message}"
        ));
    }

    lines.join("\n")
}

fn escape(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}
