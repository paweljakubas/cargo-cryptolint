use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::finding::{Finding, Severity};

#[derive(Debug, Clone)]
struct Interest {
    kind: InterestKind,
    pattern: String,
    weight: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterestKind {
    Technique,
    Rule,
}

#[derive(Debug, Default, Deserialize)]
struct CustomProfile {
    #[serde(default)]
    techniques: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CustomConfig {
    #[serde(default)]
    profiles: HashMap<String, CustomProfile>,
}

/// Apply a threat-actor profile to all findings.
///
/// Built-in profiles are `ransomware`, `apt`, `insider`, and `supply-chain`.
/// A custom TOML file supplied via `--threat-actor-config` can override them
/// or add new profiles.
pub fn apply_profile(
    findings: &mut [Finding],
    profile_name: &str,
    config_path: Option<&Path>,
) -> Result<()> {
    let interests = load_profile(profile_name, config_path)?;

    for finding in findings {
        let relevance = max_relevance(&interests, finding);
        let severity_weight = match finding.severity {
            Severity::Deny => 3.0,
            Severity::Warn => 2.0,
            Severity::Info => 1.0,
        };
        let score = (severity_weight * relevance * 100.0).round() / 100.0;

        finding.threat_actor_profile = Some(profile_name.to_string());
        finding.threat_actor_score = score;
    }

    Ok(())
}

fn load_profile(profile_name: &str, config_path: Option<&Path>) -> Result<Vec<Interest>> {
    if let Some(path) = config_path {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read threat-actor config {}", path.display()))?;
        let config: CustomConfig =
            toml::from_str(&content).with_context(|| "cannot parse threat-actor config")?;

        if let Some(profile) = config.profiles.get(profile_name) {
            return Ok(parse_custom_profile(profile));
        }
    }

    builtin_profile(profile_name)
        .with_context(|| format!("unknown threat-actor profile '{profile_name}'"))
}

fn parse_custom_profile(profile: &CustomProfile) -> Vec<Interest> {
    let mut interests = Vec::new();
    for entry in &profile.techniques {
        if let Some((pattern, weight)) = parse_weighted_entry(entry) {
            interests.push(Interest {
                kind: InterestKind::Technique,
                pattern,
                weight,
            });
        }
    }
    for entry in &profile.rules {
        if let Some((pattern, weight)) = parse_weighted_entry(entry) {
            interests.push(Interest {
                kind: InterestKind::Rule,
                pattern,
                weight,
            });
        }
    }
    interests
}

fn parse_weighted_entry(entry: &str) -> Option<(String, f64)> {
    let entry = entry.trim();
    let (pattern, weight) = if let Some(pos) = entry.rfind(':') {
        let (left, right) = entry.split_at(pos);
        (left.trim(), right.trim_start_matches(':').trim())
    } else {
        (entry, "1.0")
    };
    let weight: f64 = weight.parse().ok()?;
    if pattern.is_empty() {
        return None;
    }
    Some((pattern.to_string(), weight))
}

fn builtin_profile(name: &str) -> Option<Vec<Interest>> {
    let mut interests = Vec::new();
    match name {
        "ransomware" => {
            add_techniques(&mut interests, &[("T1486", 1.5), ("T1573.001", 1.3)]);
            add_rules(
                &mut interests,
                &[
                    ("weak-hash/md5", 1.1),
                    ("weak-hash/sha1", 1.0),
                    ("weak-cipher/des", 1.2),
                    ("weak-cipher/rc4", 1.2),
                    ("primitive-misuse/static-nonce", 1.1),
                    ("rng-misuse/nonce-reuse", 1.4),
                ],
            );
        }
        "apt" => {
            add_techniques(
                &mut interests,
                &[
                    ("T1552.004", 1.5),
                    ("T1573", 1.3),
                    ("T1195.001", 1.2),
                    ("T1550", 1.1),
                ],
            );
            add_rules(
                &mut interests,
                &[
                    ("weak-hash/md5", 1.1),
                    ("weak-hash/sha1", 1.1),
                    ("weak-rsa/key-size", 1.2),
                    ("weak-curve/unsafe-curve", 1.2),
                    ("rng-misuse/predictable-nonce", 1.3),
                    ("primitive-misuse/deterministic-ecdsa", 1.4),
                ],
            );
        }
        "insider" => {
            add_rules(
                &mut interests,
                &[
                    ("secret-lifecycle/hardcoded-secret", 1.5),
                    ("secret-lifecycle/", 1.2),
                    ("memory-hygiene/", 1.1),
                ],
            );
        }
        "supply-chain" => {
            add_rules(
                &mut interests,
                &[
                    ("supply-chain/", 1.5),
                    ("import-blocklist/", 1.2),
                    ("artifact-security/", 1.3),
                ],
            );
        }
        _ => return None,
    }
    Some(interests)
}

fn add_techniques(interests: &mut Vec<Interest>, pairs: &[(&str, f64)]) {
    for (pattern, weight) in pairs {
        interests.push(Interest {
            kind: InterestKind::Technique,
            pattern: (*pattern).to_string(),
            weight: *weight,
        });
    }
}

fn add_rules(interests: &mut Vec<Interest>, pairs: &[(&str, f64)]) {
    for (pattern, weight) in pairs {
        interests.push(Interest {
            kind: InterestKind::Rule,
            pattern: (*pattern).to_string(),
            weight: *weight,
        });
    }
}

fn max_relevance(interests: &[Interest], finding: &Finding) -> f64 {
    let mut relevance: f64 = 0.0;
    for interest in interests {
        match interest.kind {
            InterestKind::Technique => {
                if finding
                    .mitre_techniques
                    .iter()
                    .any(|t| t == &interest.pattern)
                {
                    relevance = relevance.max(interest.weight);
                }
            }
            InterestKind::Rule => {
                if matches_rule_pattern(&finding.rule_id, &interest.pattern) {
                    relevance = relevance.max(interest.weight);
                }
            }
        }
    }
    relevance
}

fn matches_rule_pattern(rule_id: &str, pattern: &str) -> bool {
    if pattern.ends_with('/') {
        rule_id.starts_with(pattern)
    } else {
        rule_id == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_finding() -> Finding {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.severity = Severity::Deny;
        finding.mitre_techniques = vec!["T1550".to_string(), "T1565".to_string()];
        finding
    }

    #[test]
    fn ransomware_scores_matching_technique() {
        let mut finding = md5_finding();
        // Add a ransomware-relevant technique.
        finding.mitre_techniques.push("T1486".to_string());
        let interests = builtin_profile("ransomware").unwrap();
        let relevance = max_relevance(&interests, &finding);
        assert!((relevance - 1.5).abs() < f64::EPSILON);
    }

    #[test]
    fn apt_scores_matching_rule() {
        let mut finding = md5_finding();
        finding.mitre_techniques.clear();
        let interests = builtin_profile("apt").unwrap();
        let relevance = max_relevance(&interests, &finding);
        assert!((relevance - 1.1).abs() < f64::EPSILON);
    }

    #[test]
    fn no_match_yields_zero_relevance() {
        let mut finding = Finding::default();
        finding.rule_id = "some/other".to_string();
        finding.severity = Severity::Info;
        finding.mitre_techniques = vec!["T9999".to_string()];
        let interests = builtin_profile("ransomware").unwrap();
        let relevance = max_relevance(&interests, &finding);
        assert!((relevance).abs() < f64::EPSILON);
    }
}
