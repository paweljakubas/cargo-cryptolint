use regex::Regex;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Fix, Location, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;

pub static HARDCODED_SECRET: CredentialScanner = CredentialScanner;

pub struct CredentialScanner;

impl Rule for CredentialScanner {
    fn id(&self) -> &'static str {
        "secret-lifecycle/hardcoded-secret"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        for pattern in PATTERNS {
            let regex = match Regex::new(pattern.regex) {
                Ok(regex) => regex,
                Err(error) => {
                    eprintln!("warning: invalid hardcoded-secret regex: {error}");
                    continue;
                }
            };

            for mat in regex.find_iter(context.source) {
                emit(context, findings, mat.start(), mat.end(), pattern.message);
            }
        }
    }
}

struct Pattern {
    regex: &'static str,
    message: &'static str,
}

const PATTERNS: &[Pattern] = &[
    Pattern {
        regex: r#"(?i)(api[_-]?key|apikey)\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,})["']"#,
        message: "Possible hardcoded API key",
    },
    Pattern {
        regex: r#"(?i)(password|passwd|pwd)\s*[:=]\s*["']([^"']+)["']"#,
        message: "Possible hardcoded password",
    },
    Pattern {
        regex: r#"(?i)(secret|client_secret)\s*[:=]\s*["']([^"']+)["']"#,
        message: "Possible hardcoded secret",
    },
    Pattern {
        regex: r#"(?i)(token|access_token|auth_token)\s*[:=]\s*["']([^"']+)["']"#,
        message: "Possible hardcoded token",
    },
    Pattern {
        regex: r"AKIA[0-9A-Z]{16}",
        message: "Possible hardcoded AWS access key ID",
    },
    Pattern {
        regex: r"gh[pousr]_[A-Za-z0-9_]{36,}",
        message: "Possible hardcoded GitHub token",
    },
];

fn emit(
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    start_byte: usize,
    end_byte: usize,
    message: &'static str,
) {
    if start_byte >= context.source.len() || end_byte > context.source.len() {
        return;
    }

    let snippet = context.source[start_byte..end_byte].to_string();
    let normalized = normalize_snippet(&snippet);

    let (line, column) = byte_offset_to_line_column(context.source, start_byte);
    let (end_line, end_column) = byte_offset_to_line_column(context.source, end_byte);

    let location = Location {
        path: context.path.to_path_buf(),
        line,
        column,
        end_line,
        end_column,
    };

    let fingerprint = fingerprint(
        "secret-lifecycle/hardcoded-secret",
        context.package,
        context.path,
        "<regex>",
        &normalized,
        1,
    );

    findings.push(Finding {
        rule_id: "secret-lifecycle/hardcoded-secret".to_string(),
        severity: Severity::Warn,
        confidence: Confidence::Low,
        message: message.to_string(),
        attack: "Hardcoded credentials can be leaked through source control, build artifacts, or \
                 decompiled binaries."
            .to_string(),
        help: "Load secrets from environment variables, a secrets manager, or encrypted config at \
               runtime."
            .to_string(),
        references: vec!["CWE-798".to_string(), "CWE-259".to_string()],
        location: location.clone(),
        snippet,
        fingerprint,
        allowed: false,
        allow_reason: None,
        allow_ticket: None,
        allow_expires: None,
        fixes: vec![Fix {
            description: "Replace hardcoded secret with runtime configuration".to_string(),
            location,
            replacement: "/* load from environment or secrets manager */".to_string(),
        }],
        ..Finding::default()
    });
}

fn byte_offset_to_line_column(source: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &source[..byte_offset.min(source.len())];
    let line = prefix.matches('\n').count() + 1;
    let column = prefix.rfind('\n').map_or(prefix.chars().count(), |idx| {
        prefix[idx + 1..].chars().count()
    }) + 1;
    (line, column)
}
