use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::finding::{Finding, Severity};
use crate::rules;

pub fn default_toml() -> String {
    let mut lines = vec![
        "# cargo-cryptolint policy file".to_string(),
        "#".to_string(),
        "# Rule severity: deny | warn | info | off".to_string(),
        "".to_string(),
        "[rules]".to_string(),
    ];

    for rule in rules::all() {
        let severity = match rule.default_severity() {
            Severity::Deny => "deny",
            Severity::Warn => "warn",
            Severity::Info => "info",
        };
        lines.push(format!("{} = {:?}", rule.id(), severity));
    }

    lines.extend([
        "".to_string(),
        "# Allowlist a finding with justification and expiry (YYYY-MM-DD).".to_string(),
        "#".to_string(),
        "# [[allowlist]]".to_string(),
        "# rule = \"weak-hash/md5\"".to_string(),
        "# path = \"tests/fixtures/\"".to_string(),
        "# reason = \"Only used in test fixtures\"".to_string(),
        "# expires = \"2026-12-31\"".to_string(),
        "# ticket = \"SEC-123\"".to_string(),
    ]);

    lines.join("\n") + "\n"
}

pub fn write_default(path: &Path) -> Result<()> {
    fs::write(path, default_toml())
        .with_context(|| format!("cannot write default config to {}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleConfig {
    Off,
    Deny,
    Warn,
    Info,
}

impl RuleConfig {
    pub fn to_severity(self) -> Severity {
        match self {
            RuleConfig::Off => unreachable!("Off is filtered before conversion"),
            RuleConfig::Deny => Severity::Deny,
            RuleConfig::Warn => Severity::Warn,
            RuleConfig::Info => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllowlistEntry {
    pub rule: String,
    pub path: String,
    pub reason: Option<String>,
    pub expires: Option<String>,
    pub ticket: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub rules: HashMap<String, RuleConfig>,
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
}

impl Config {
    pub fn load(explicit: Option<&Path>, manifest: Option<&Path>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::from_file(path);
        }

        if let Some(path) = Self::discover(manifest) {
            return Self::from_file(&path);
        }

        Ok(Self::default())
    }

    fn discover(manifest: Option<&Path>) -> Option<PathBuf> {
        const FILE_NAME: &str = "cargo-cryptolint.toml";

        if let Ok(cwd) = std::env::current_dir() {
            let candidate = cwd.join(FILE_NAME);
            if candidate.exists() {
                return Some(candidate);
            }
        }

        if let Some(manifest) = manifest {
            if let Some(parent) = manifest.parent() {
                let candidate = parent.join(FILE_NAME);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }

        None
    }

    fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        toml::from_str(&content).with_context(|| format!("cannot parse config {}", path.display()))
    }

    pub fn is_enabled(&self, rule_id: &str) -> bool {
        !matches!(self.rules.get(rule_id), Some(RuleConfig::Off))
    }

    pub fn effective_severity(&self, rule_id: &str, default: Severity) -> Severity {
        self.rules
            .get(rule_id)
            .copied()
            .map(RuleConfig::to_severity)
            .unwrap_or(default)
    }

    pub fn is_allowed(&self, finding: &Finding) -> bool {
        self.allowing_entry(finding).is_some()
    }

    pub fn allowing_entry(&self, finding: &Finding) -> Option<&AllowlistEntry> {
        let today = chrono::Local::now().date_naive();

        for entry in &self.allowlist {
            if entry.rule != finding.rule_id {
                continue;
            }
            if !path_matches(&entry.path, &finding.location.path.to_string_lossy()) {
                continue;
            }

            if let Some(expires) = &entry.expires {
                if let Ok(date) = chrono::NaiveDate::parse_from_str(expires, "%Y-%m-%d") {
                    if date < today {
                        continue;
                    }
                }
            }

            return Some(entry);
        }

        None
    }
}

fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.ends_with('/') {
        path.starts_with(pattern)
    } else {
        path == pattern
    }
}
