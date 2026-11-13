use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::Value;

/// Compare two audit evidence packages and return a Markdown diff report.
pub fn diff(old_dir: &Path, new_dir: &Path) -> Result<String> {
    let old = load_findings(old_dir).context("cannot load findings from old package")?;
    let new = load_findings(new_dir).context("cannot load findings from new package")?;

    let old_fingerprints: BTreeSet<_> = old.keys().cloned().collect();
    let new_fingerprints: BTreeSet<_> = new.keys().cloned().collect();

    let resolved: Vec<_> = old_fingerprints.difference(&new_fingerprints).collect();
    let introduced: Vec<_> = new_fingerprints.difference(&old_fingerprints).collect();
    let unchanged: Vec<_> = old_fingerprints.intersection(&new_fingerprints).collect();

    let mut output = String::new();
    output.push_str("# Audit Package Diff\n\n");
    output.push_str(&format!("- **old package**: `{}`\n", old_dir.display()));
    output.push_str(&format!("- **new package**: `{}`\n\n", new_dir.display()));

    output.push_str("| Metric | Count |\n");
    output.push_str("|--------|-------|\n");
    output.push_str(&format!("| resolved | {} |\n", resolved.len()));
    output.push_str(&format!("| introduced | {} |\n", introduced.len()));
    output.push_str(&format!("| unchanged | {} |\n\n", unchanged.len()));

    if !resolved.is_empty() {
        output.push_str("## Resolved findings\n\n");
        for fp in &resolved {
            let finding = &old[*fp];
            output.push_str(&format!("- `{}` — {}\n", fp, finding.title));
        }
        output.push('\n');
    }

    if !introduced.is_empty() {
        output.push_str("## Introduced findings\n\n");
        for fp in &introduced {
            let finding = &new[*fp];
            output.push_str(&format!(
                "- `{}` — {} (`{}` at `{}:{}`)\n",
                fp, finding.title, finding.rule_id, finding.path, finding.line
            ));
        }
        output.push('\n');
    }

    if !unchanged.is_empty() {
        output.push_str("## Unchanged findings\n\n");
        for fp in &unchanged {
            let finding = &new[*fp];
            output.push_str(&format!(
                "- `{}` — {} (`{}`)\n",
                fp, finding.title, finding.rule_id
            ));
        }
        output.push('\n');
    }

    Ok(output)
}

struct FindingSummary {
    rule_id: String,
    title: String,
    path: String,
    line: u32,
}

fn load_findings(dir: &Path) -> Result<BTreeMap<String, FindingSummary>> {
    let path = dir.join("findings.json");
    let text =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    let items = value
        .get("findings")
        .and_then(|v| v.as_array())
        .context("findings.json missing 'findings' array")?;

    let mut map = BTreeMap::new();
    for item in items {
        let fingerprint = item
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .context("finding missing fingerprint")?
            .to_string();
        let rule_id = item
            .get("rule_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let message = item
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let title = message.lines().next().unwrap_or(&message).to_string();
        let location = item.get("location").and_then(|v| v.as_object());
        let path = location
            .and_then(|loc| loc.get("path").and_then(|v| v.as_str()))
            .unwrap_or("unknown")
            .to_string();
        let line = location
            .and_then(|loc| loc.get("line").and_then(|v| v.as_u64()))
            .unwrap_or(0) as u32;
        map.insert(
            fingerprint,
            FindingSummary {
                rule_id,
                title,
                path,
                line,
            },
        );
    }
    Ok(map)
}
