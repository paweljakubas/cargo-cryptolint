use std::path::PathBuf;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Deny,
    Warn,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn cli_label(self) -> &'static str {
        match self {
            Self::Deny => "error",
            Self::Warn => "warning",
            Self::Info => "note",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Deny => "deny",
            Self::Warn => "warn",
            Self::Info => "info",
        };
        f.write_str(label)
    }
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Location {
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Fix {
    pub description: String,
    pub location: Location,
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub short_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: String,
    pub cwe: Option<String>,
    pub ai_fix: Option<String>,
    pub ai_explanation: Option<String>,
    pub attack: String,
    pub help: String,
    pub references: Vec<String>,
    pub exploit_scenario: String,
    pub mitre_techniques: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sparta_techniques: Vec<String>,
    pub cvss_score: f64,
    pub cvss_vector: String,
    pub blue_team_recommendation: String,
    pub sdlc_recommendation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_actor_profile: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub threat_actor_score: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub d3fend_techniques: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub red_team_procedure: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kev_cves: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_score: Option<f64>,
    pub location: Location,
    pub snippet: String,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_expires: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub suppressed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression_justification: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixes: Vec<Fix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditor_note: Option<AuditorNote>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct AuditorNote {
    pub status: String,
    pub note: String,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn is_zero(value: &f64) -> bool {
    value.abs() < f64::EPSILON
}

impl Default for Finding {
    fn default() -> Self {
        Self {
            rule_id: String::new(),
            short_id: String::new(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            message: String::new(),
            cwe: None,
            ai_fix: None,
            ai_explanation: None,
            attack: String::new(),
            help: String::new(),
            references: Vec::new(),
            exploit_scenario: String::new(),
            mitre_techniques: Vec::new(),
            sparta_techniques: Vec::new(),
            cvss_score: 0.0,
            cvss_vector: String::new(),
            blue_team_recommendation: String::new(),
            sdlc_recommendation: String::new(),
            threat_actor_profile: None,
            threat_actor_score: 0.0,
            d3fend_techniques: Vec::new(),
            red_team_procedure: String::new(),
            kev_cves: Vec::new(),
            epss_score: None,
            location: Location {
                path: PathBuf::new(),
                line: 0,
                column: 0,
                end_line: 0,
                end_column: 0,
            },
            snippet: String::new(),
            fingerprint: String::new(),
            allowed: false,
            allow_reason: None,
            allow_ticket: None,
            allow_expires: None,
            suppressed: false,
            suppression_kind: None,
            suppression_justification: None,
            fixes: Vec::new(),
            auditor_note: None,
        }
    }
}
