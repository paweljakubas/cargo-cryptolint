use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::finding::Finding;

const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_BASE: &str = "https://api.first.org/data/v1/epss";
const CACHE_STALE_SECONDS: u64 = 24 * 60 * 60;

const FALLBACK_JSON: &str = include_str!("threat_intel_fallback.json");

#[derive(Debug, Default, Deserialize)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize, Clone)]
struct KevEntry {
    #[serde(rename = "cveID", alias = "cve_id")]
    cve_id: String,
    #[serde(rename = "vendorProject", alias = "vendor_project")]
    vendor_project: String,
    #[serde(rename = "product", alias = "product")]
    product: String,
    epss: Option<f64>,
}

/// Enrich findings with KEV/CVE and EPSS data.
///
/// This function never fails the scan. Network errors fall back to the embedded
/// catalog, and missing cache files are created on the next refresh.
pub fn enrich(
    findings: &mut [Finding],
    cache_path: Option<&Path>,
    refresh: bool,
    quiet: bool,
) {
    if findings.is_empty() {
        return;
    }

    let catalog = load_catalog(cache_path, refresh, quiet);

    // Collect unique CVEs to query EPSS once.
    let mut cve_set: HashSet<String> = HashSet::new();
    for finding in &mut *findings {
        let keywords = finding_keywords(finding);
        let matches: Vec<KevEntry> = catalog
            .vulnerabilities
            .iter()
            .filter(|e| entry_matches(e, &keywords))
            .cloned()
            .collect();
        if !matches.is_empty() {
            finding.kev_cves = matches.iter().map(|e| e.cve_id.clone()).collect();
            finding.epss_score = matches.iter().filter_map(|e| e.epss).max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            for entry in &matches {
                cve_set.insert(entry.cve_id.clone());
            }
        }
    }

    // Optionally enrich EPSS from the network for any CVE that lacks a score.
    if !cve_set.is_empty() {
        if let Ok(scores) = fetch_epss_scores(&cve_set) {
            for finding in findings.iter_mut().filter(|f| !f.kev_cves.is_empty()) {
                if finding.epss_score.is_none() {
                    let max = finding
                        .kev_cves
                        .iter()
                        .filter_map(|cve| scores.get(cve))
                        .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    finding.epss_score = max.copied();
                }
            }
        }
    }
}

fn load_catalog(cache_path: Option<&Path>, refresh: bool, _quiet: bool) -> KevCatalog {
    let cache = cache_path.map(PathBuf::from).unwrap_or_else(default_cache_path);

    if !refresh && cache.exists() {
        if let Ok(metadata) = cache.metadata() {
            if let Ok(modified) = metadata.modified() {
                if let Ok(age) = SystemTime::now().duration_since(modified) {
                    if age < Duration::from_secs(CACHE_STALE_SECONDS) {
                        if let Ok(text) = std::fs::read_to_string(&cache) {
                            if let Ok(catalog) = parse_catalog(&text) {
                                return catalog;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(text) = fetch_kev() {
        if let Ok(catalog) = parse_catalog(&text) {
            if let Some(parent) = cache.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&cache, &text);
            return catalog;
        }
    }

    if cache.exists() {
        if let Ok(text) = std::fs::read_to_string(&cache) {
            if let Ok(catalog) = parse_catalog(&text) {
                return catalog;
            }
        }
    }

    parse_catalog(FALLBACK_JSON).unwrap_or_default()
}

fn parse_catalog(text: &str) -> Result<KevCatalog> {
    serde_json::from_str(text).context("cannot parse threat-intel catalog")
}

fn fetch_kev() -> Result<String> {
    ureq::get(KEV_URL)
        .timeout(Duration::from_secs(20))
        .call()
        .context("KEV download failed")?
        .into_string()
        .context("cannot read KEV response")
}

fn fetch_epss_scores(cves: &HashSet<String>) -> Result<HashMap<String, f64>> {
    let cve_list: Vec<String> = cves.iter().cloned().collect();
    let url = format!("{}?cve={}", EPSS_BASE, cve_list.join(","));
    let response = ureq::get(&url)
        .timeout(Duration::from_secs(20))
        .call()
        .context("EPSS download failed")?;

    #[derive(Deserialize)]
    struct EpssResponse {
        #[serde(default)]
        data: Vec<EpssEntry>,
    }
    #[derive(Deserialize)]
    struct EpssEntry {
        cve: String,
        epss: String,
    }

    let text = response.into_string().context("cannot read EPSS response")?;
    let body: EpssResponse = serde_json::from_str(&text).context("cannot parse EPSS response")?;
    let mut map = HashMap::new();
    for entry in body.data {
        if let Ok(value) = entry.epss.parse::<f64>() {
            map.insert(entry.cve, value);
        }
    }
    Ok(map)
}

fn default_cache_path() -> PathBuf {
    let base = if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        PathBuf::from(xdg)
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".cache")
    } else {
        std::env::temp_dir()
    };
    base.join("cargo-cryptolint").join("kev.json")
}

fn finding_keywords(finding: &Finding) -> HashSet<String> {
    let mut keywords = HashSet::new();
    if finding.rule_id.starts_with("supply-chain") {
        // Extract crate name from messages such as "Vulnerable crypto dependency: rsa 0.9.0 (...)".
        if let Some(rest) = finding.message.split(':').nth(1) {
            if let Some(word) = rest.split_whitespace().next() {
                keywords.insert(word.to_lowercase());
            }
        }
    }
    for token in finding.rule_id.split(|c: char| c == '/' || c == '-') {
        let token = token.to_lowercase();
        if !token.is_empty() {
            keywords.insert(token);
        }
    }
    for token in finding.message.split(|c: char| !c.is_alphanumeric()) {
        let token = token.to_lowercase();
        if !token.is_empty() {
            keywords.insert(token);
        }
    }
    keywords
}

fn entry_matches(entry: &KevEntry, keywords: &HashSet<String>) -> bool {
    let vendor = entry.vendor_project.to_lowercase();
    let product = entry.product.to_lowercase();
    keywords.iter().any(|kw| vendor.contains(kw) || product.contains(kw) || kw == &vendor || kw == &product)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_catalog_parses() {
        let catalog = parse_catalog(FALLBACK_JSON).unwrap();
        assert!(!catalog.vulnerabilities.is_empty());
    }

    #[test]
    fn keywords_extract_crate_name() {
        let mut finding = Finding::default();
        finding.rule_id = "supply-chain/vulnerable-crypto-crate".to_string();
        finding.message = "Vulnerable crypto dependency: rsa 0.9.0 (RUSTSEC-...)".to_string();
        let keywords = finding_keywords(&finding);
        assert!(keywords.contains("rsa"));
    }
}
