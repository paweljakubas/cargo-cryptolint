use std::collections::BTreeSet;

use serde::Serialize;

use crate::engine::ScanOutcome;
use crate::report::attack_graph;

#[derive(Serialize)]
pub struct PurpleMetrics {
    pub attack_paths: usize,
    pub mapped_techniques: usize,
    pub techniques_with_detection_rules: usize,
    pub detection_coverage_percent: f64,
    pub mean_cvss: f64,
    pub mean_threat_actor_score: f64,
    pub kev_count: usize,
}

pub fn render(outcome: &ScanOutcome) -> String {
    let metrics = compute(outcome);
    serde_json::to_string_pretty(&metrics).unwrap_or_else(|_| "{}\n".to_string())
}

pub fn compute(outcome: &ScanOutcome) -> PurpleMetrics {
    let findings = &outcome.findings;

    let mut all_techniques: BTreeSet<String> = BTreeSet::new();
    let mut covered_techniques: BTreeSet<String> = BTreeSet::new();
    for finding in findings {
        for technique in &finding.mitre_techniques {
            all_techniques.insert(technique.clone());
            if !finding.blue_team_recommendation.is_empty() {
                covered_techniques.insert(technique.clone());
            }
        }
    }

    let mapped_techniques = all_techniques.len();
    let techniques_with_detection_rules = covered_techniques.len();
    let detection_coverage_percent = if mapped_techniques == 0 {
        100.0
    } else {
        (techniques_with_detection_rules as f64 / mapped_techniques as f64) * 100.0
    };

    let (mean_cvss, mean_threat_actor_score) = if findings.is_empty() {
        (0.0, 0.0)
    } else {
        let cvss_sum: f64 = findings.iter().map(|f| f.cvss_score).sum();
        let actor_sum: f64 = findings.iter().map(|f| f.threat_actor_score).sum();
        (
            (cvss_sum / findings.len() as f64 * 100.0).round() / 100.0,
            (actor_sum / findings.len() as f64 * 100.0).round() / 100.0,
        )
    };

    let mut kev_cves: BTreeSet<String> = BTreeSet::new();
    for finding in findings {
        for cve in &finding.kev_cves {
            kev_cves.insert(cve.clone());
        }
    }

    PurpleMetrics {
        attack_paths: attack_graph::attack_path_count(findings),
        mapped_techniques,
        techniques_with_detection_rules,
        detection_coverage_percent: (detection_coverage_percent * 100.0).round() / 100.0,
        mean_cvss,
        mean_threat_actor_score,
        kev_count: kev_cves.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Severity};

    #[test]
    fn metrics_for_empty_outcome() {
        let outcome = ScanOutcome {
            files_scanned: 0,
            parsed: 0,
            parse_errors: 0,
            findings: vec![],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let metrics = compute(&outcome);
        assert_eq!(metrics.attack_paths, 0);
        assert_eq!(metrics.mapped_techniques, 0);
        assert_eq!(metrics.detection_coverage_percent, 100.0);
    }

    #[test]
    fn metrics_count_techniques_and_kev() {
        let mut finding = Finding::default();
        finding.rule_id = "weak-hash/md5".to_string();
        finding.severity = Severity::Deny;
        finding.mitre_techniques = vec!["T1550".to_string()];
        finding.blue_team_recommendation = "Alert on MD5.".to_string();
        finding.cvss_score = 7.5;
        finding.kev_cves = vec!["CVE-2022-37454".to_string()];

        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![finding],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let metrics = compute(&outcome);
        assert_eq!(metrics.mapped_techniques, 1);
        assert_eq!(metrics.techniques_with_detection_rules, 1);
        assert_eq!(metrics.kev_count, 1);
        assert!((metrics.mean_cvss - 7.5).abs() < f64::EPSILON);
    }
}
