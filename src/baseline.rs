use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Sarif {
    runs: Vec<Run>,
}

#[derive(Debug, Deserialize)]
struct Run {
    results: Vec<SarifResult>,
}

#[derive(Debug, Deserialize)]
struct SarifResult {
    fingerprints: Option<serde_json::Map<String, serde_json::Value>>,
}

pub fn load_fingerprints(path: &Path) -> Result<HashSet<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("cannot read baseline {}", path.display()))?;

    if looks_like_json(&content) {
        load_from_sarif(&content)
    } else {
        Ok(load_from_text(&content))
    }
}

fn looks_like_json(content: &str) -> bool {
    let trimmed = content.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

fn load_from_sarif(content: &str) -> Result<HashSet<String>> {
    let sarif: Sarif =
        serde_json::from_str(content).with_context(|| "cannot parse baseline SARIF")?;

    let mut fingerprints = HashSet::new();
    for run in sarif.runs {
        for result in run.results {
            if let Some(fps) = result.fingerprints {
                if let Some(value) = fps.get("blake3") {
                    if let Some(text) = value.as_str() {
                        fingerprints.insert(text.to_string());
                    }
                }
            }
        }
    }

    Ok(fingerprints)
}

fn load_from_text(content: &str) -> HashSet<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect()
}

pub fn write_fingerprints(path: &Path, fingerprints: &[String]) -> Result<()> {
    let mut content = String::from("# cargo-cryptolint baseline\n");
    content.push_str("# One fingerprint per line. Regenerate with --write-baseline.\n");
    for fingerprint in fingerprints {
        content.push_str(fingerprint);
        content.push('\n');
    }
    fs::write(path, content).with_context(|| format!("cannot write baseline {}", path.display()))
}
