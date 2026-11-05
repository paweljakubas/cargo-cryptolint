use std::collections::HashMap;

use serde::Serialize;

use crate::finding::{Finding, Severity};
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
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportingDescriptor {
    id: &'static str,
    name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    short_description: Option<Message>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<RuleProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleProperties {
    standards: &'static [&'static str],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Result {
    rule_id: &'static str,
    level: &'static str,
    message: Message,
    locations: Vec<Location>,
    fingerprints: HashMap<&'static str, String>,
    properties: ResultProperties,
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
    attack: &'static str,
    help: &'static str,
    references: Vec<&'static str>,
    standards: &'static [&'static str],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
}

pub fn render(findings: &[Finding]) -> String {
    let rules: Vec<ReportingDescriptor> = rules::all()
        .iter()
        .map(|rule| ReportingDescriptor {
            id: rule.id(),
            name: rule.id(),
            short_description: None,
            properties: Some(RuleProperties {
                standards: rule.standards(),
            }),
        })
        .collect();

    let results: Vec<Result> = findings.iter().map(to_result).collect();

    let sarif = Sarif {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "cargo-cryptolint",
                    version: env!("CARGO_PKG_VERSION"),
                    rules,
                },
            },
            results,
            invocations: vec![Invocation {
                execution_successful: true,
            }],
        }],
    };

    serde_json::to_string_pretty(&sarif).expect("SARIF serialization should not fail")
}

fn to_result(finding: &Finding) -> Result {
    let mut fingerprints = HashMap::new();
    fingerprints.insert("blake3", finding.fingerprint.clone());

    Result {
        rule_id: finding.rule_id,
        level: level(finding.severity),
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
        properties: ResultProperties {
            attack: finding.attack,
            help: finding.help,
            references: finding.references.to_vec(),
            standards: rules::standards_for(finding.rule_id),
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
