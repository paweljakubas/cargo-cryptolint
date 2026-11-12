use regex::Regex;
use serde::Deserialize;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Fix, Location, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::rules::bip39_words::BIP39_ENGLISH;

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
        let patterns = configured_patterns(context);
        let entropy_threshold = context
            .config
            .rule_param::<f64>("secret-lifecycle/hardcoded-secret", "entropy_threshold")
            .unwrap_or(0.0);

        for pattern in &patterns {
            let regex = match Regex::new(&pattern.regex) {
                Ok(regex) => regex,
                Err(error) => {
                    eprintln!("warning: invalid hardcoded-secret regex: {error}");
                    continue;
                }
            };

            for mat in regex.find_iter(context.source) {
                let snippet = &context.source[mat.start()..mat.end()];
                if entropy_threshold > 0.0
                    && shannon_entropy(secret_value(snippet)) < entropy_threshold
                {
                    continue;
                }
                emit(context, findings, mat.start(), mat.end(), &pattern.message);
            }
        }

        detect_bip39_seed_phrases(context, findings);
    }
}

fn detect_bip39_seed_phrases(context: &FileContext<'_>, findings: &mut Vec<Finding>) {
    // Seed phrases are usually assigned to variables named seed/mnemonic/recovery.
    let Ok(seed_re) = Regex::new(r#"(?i)(seed|mnemonic|recovery)\s*[:=]\s*["']([^"']{20,})["']"#)
    else {
        return;
    };

    for cap in seed_re.captures_iter(context.source) {
        let Some(value) = cap.get(2) else {
            continue;
        };
        let phrase = value.as_str();
        let bip39_words = phrase
            .split_whitespace()
            .map(|word| word.to_lowercase())
            .filter(|word| BIP39_ENGLISH.binary_search(&word.as_str()).is_ok())
            .count();
        if bip39_words >= 12 {
            emit(
                context,
                findings,
                value.start(),
                value.end(),
                "Possible hardcoded BIP-39 seed phrase",
            );
        }
    }
}

#[derive(Clone, Deserialize)]
struct RegexPattern {
    regex: String,
    message: String,
}

fn default_patterns() -> Vec<RegexPattern> {
    vec![
        RegexPattern {
            regex: r#"(?i)(api[_-]?key|apikey)\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,})["']"#.to_string(),
            message: "Possible hardcoded API key".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)(password|passwd|pwd)\s*[:=]\s*["']([^"']+)["']"#.to_string(),
            message: "Possible hardcoded password".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)(secret|client_secret)\s*[:=]\s*["']([^"']+)["']"#.to_string(),
            message: "Possible hardcoded secret".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)(token|access_token|auth_token)\s*[:=]\s*["']([^"']+)["']"#.to_string(),
            message: "Possible hardcoded token".to_string(),
        },
        RegexPattern {
            regex: r"AKIA[0-9A-Z]{16}".to_string(),
            message: "Possible hardcoded AWS access key ID".to_string(),
        },
        RegexPattern {
            regex: r"gh[pousr]_[A-Za-z0-9_]{36,}".to_string(),
            message: "Possible hardcoded GitHub token".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)aws_secret_access_key\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']"#.to_string(),
            message: "Possible hardcoded AWS secret access key".to_string(),
        },
        RegexPattern {
            regex: r"(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----".to_string(),
            message: "Possible hardcoded PEM private key".to_string(),
        },
        RegexPattern {
            regex: r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*".to_string(),
            message: "Possible hardcoded JWT".to_string(),
        },
        RegexPattern {
            regex: r"(?i)sk_(live|test)_[0-9a-zA-Z]{24,}".to_string(),
            message: "Possible hardcoded Stripe secret key".to_string(),
        },
        RegexPattern {
            regex: r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*".to_string(),
            message: "Possible hardcoded Slack token".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)(private_key|privkey|secret_key)\s*[:=]\s*["']([^"']+)["']"#.to_string(),
            message: "Possible hardcoded private/secret key".to_string(),
        },
        RegexPattern {
            regex: r#"(?i)(seed|mnemonic|recovery)\s*[:=]\s*["']([^"']{20,})["']"#.to_string(),
            message: "Possible hardcoded seed phrase".to_string(),
        },
    ]
}

fn configured_patterns(context: &FileContext<'_>) -> Vec<RegexPattern> {
    context
        .config
        .rule_param::<Vec<RegexPattern>>("secret-lifecycle/hardcoded-secret", "patterns")
        .unwrap_or_else(default_patterns)
}

fn secret_value(snippet: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(start) = snippet.find(quote) {
            let after = &snippet[start + 1..];
            if let Some(end) = after.find(quote) {
                return &after[..end];
            }
        }
    }
    snippet
}

fn shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in input.bytes() {
        counts[byte as usize] += 1;
    }
    let len = input.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn emit(
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    start_byte: usize,
    end_byte: usize,
    message: &str,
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
