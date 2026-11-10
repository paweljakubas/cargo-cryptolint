use std::collections::HashMap;

use serde::Serialize;

use crate::engine::ScanOutcome;
use crate::finding::{Finding, Severity};
use crate::report::SCHEMA_VERSION;
use crate::rules;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sarif {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<Run>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    tool: Tool,
    results: Vec<Result>,
    invocations: Vec<Invocation>,
    #[serde(rename = "cargoCryptolint", skip_serializing_if = "Option::is_none")]
    cargo_cryptolint: Option<RunProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunProperties {
    schema_version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Tool {
    driver: Driver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: &'static str,
    version: &'static str,
    rules: Vec<ReportingDescriptor>,
    #[serde(rename = "cargoCryptolint", skip_serializing_if = "Option::is_none")]
    cargo_cryptolint: Option<DriverProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DriverProperties {
    schema_version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportingDescriptor {
    id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    short_description: Option<Message>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<RuleProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleProperties {
    standards: &'static [&'static str],
    short_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe: Option<String>,
    #[serde(rename = "cargoCryptolint", skip_serializing_if = "Option::is_none")]
    cargo_cryptolint: Option<RuleCargoProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleCargoProperties {
    schema_version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Result {
    rule_id: String,
    level: &'static str,
    message: Message,
    locations: Vec<Location>,
    fingerprints: HashMap<&'static str, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressions: Option<Vec<Suppression>>,
    properties: ResultProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Suppression {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    justification: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: PhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: ArtifactLocation,
    region: Region,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: usize,
    start_column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<Snippet>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snippet {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultProperties {
    attack: String,
    help: String,
    references: Vec<String>,
    standards: &'static [&'static str],
    confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe: Option<String>,
    #[serde(rename = "cargoCryptolint")]
    cargo_cryptolint: CargoCryptolintProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CargoCryptolintProperties {
    schema_version: &'static str,
    short_id: String,
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_expires: Option<String>,
    suppressed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppression_justification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_fix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_explanation: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
}

pub fn render(outcome: &ScanOutcome) -> String {
    let mut rules: Vec<ReportingDescriptor> = rules::all()
        .iter()
        .map(|rule| ReportingDescriptor {
            id: rule.id().to_string(),
            name: rule.short_id().to_string(),
            short_description: None,
            properties: Some(RuleProperties {
                standards: rule.standards(),
                short_id: rule.short_id().to_string(),
                cwe: rule.cwe().map(|cwe| cwe.to_string()),
                cargo_cryptolint: Some(RuleCargoProperties {
                    schema_version: SCHEMA_VERSION,
                }),
            }),
        })
        .collect();
    rules.extend(outcome.extra_rules.iter().map(|rule| ReportingDescriptor {
        id: rule.id.clone(),
        name: rule.short_id.clone(),
        short_description: None,
        properties: Some(RuleProperties {
            standards: rule.standards,
            short_id: rule.short_id.clone(),
            cwe: rule.cwe.clone(),
            cargo_cryptolint: Some(RuleCargoProperties {
                schema_version: SCHEMA_VERSION,
            }),
        }),
    }));

    let mut results: Vec<Result> = outcome
        .findings
        .iter()
        .map(|f| to_result(f, false, false))
        .collect();
    results.extend(outcome.allowed.iter().map(|f| to_result(f, true, false)));
    results.extend(outcome.suppressed.iter().map(|f| to_result(f, false, true)));

    let sarif = Sarif {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "cargo-cryptolint",
                    version: env!("CARGO_PKG_VERSION"),
                    rules,
                    cargo_cryptolint: Some(DriverProperties {
                        schema_version: SCHEMA_VERSION,
                    }),
                },
            },
            results,
            invocations: vec![Invocation {
                execution_successful: true,
            }],
            cargo_cryptolint: Some(RunProperties {
                schema_version: SCHEMA_VERSION,
            }),
        }],
    };

    serde_json::to_string_pretty(&sarif).expect("SARIF serialization should not fail")
}

fn to_result(finding: &Finding, allowed: bool, suppressed: bool) -> Result {
    let mut fingerprints = HashMap::new();
    fingerprints.insert("blake3", finding.fingerprint.clone());

    let suppressions = if allowed {
        Some(vec![Suppression {
            kind: "external",
            justification: finding.allow_reason.clone(),
        }])
    } else if suppressed {
        Some(vec![Suppression {
            kind: "inSource",
            justification: finding.suppression_justification.clone(),
        }])
    } else {
        None
    };

    Result {
        rule_id: finding.rule_id.clone(),
        level: if allowed || suppressed {
            "none"
        } else {
            level(finding.severity)
        },
        message: Message {
            text: finding.message.clone(),
        },
        locations: vec![Location {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: finding.location.path.to_string_lossy().to_string(),
                },
                region: Region {
                    start_line: finding.location.line,
                    start_column: finding.location.column,
                    snippet: Some(Snippet {
                        text: finding.snippet.clone(),
                    }),
                },
            },
        }],
        fingerprints,
        suppressions,
        properties: ResultProperties {
            attack: finding.attack.clone(),
            help: finding.help.clone(),
            references: finding.references.clone(),
            standards: rules::standards_for(&finding.rule_id),
            confidence: confidence_label(finding.confidence),
            cwe: finding.cwe.clone(),
            cargo_cryptolint: CargoCryptolintProperties {
                schema_version: SCHEMA_VERSION,
                short_id: finding.short_id.clone(),
                allowed,
                allow_reason: finding.allow_reason.clone(),
                allow_ticket: finding.allow_ticket.clone(),
                allow_expires: finding.allow_expires.clone(),
                suppressed,
                suppression_justification: finding.suppression_justification.clone(),
                ai_fix: finding.ai_fix.clone(),
                ai_explanation: finding.ai_explanation.clone(),
            },
        },
    }
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Deny => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}

fn confidence_label(confidence: crate::finding::Confidence) -> &'static str {
    match confidence {
        crate::finding::Confidence::Low => "low",
        crate::finding::Confidence::Medium => "medium",
        crate::finding::Confidence::High => "high",
    }
}
