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

    let sarif: Sarif = serde_json::from_str(&content)
        .with_context(|| format!("cannot parse baseline SARIF {}", path.display()))?;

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
