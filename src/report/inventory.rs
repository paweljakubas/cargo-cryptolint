use std::collections::BTreeMap;

use serde::Serialize;

use crate::cli::OutputFormat;
use crate::finding::Location;
use crate::inventory::InventoryItem;

#[derive(Serialize)]
struct InventoryReport<'a> {
    items: &'a [InventoryItem],
    summary: Summary,
    pqc_readiness: PqcReadiness<'a>,
}

#[derive(Serialize)]
struct Summary {
    total: usize,
    by_family: BTreeMap<String, usize>,
    by_approval: BTreeMap<String, usize>,
}

#[derive(Serialize)]
struct PqcReadiness<'a> {
    score: u8,
    assessed_count: usize,
    quantum_safe_count: usize,
    quantum_vulnerable_count: usize,
    unknown_count: usize,
    vulnerable_items: Vec<VulnerableItem<'a>>,
}

#[derive(Serialize)]
struct VulnerableItem<'a> {
    name: &'a str,
    family: String,
    location: &'a Location,
}

pub fn render(items: &[InventoryItem], format: OutputFormat) -> anyhow::Result<String> {
    let mut items = items.to_vec();
    items.sort_by(|left, right| {
        left.family
            .to_string()
            .cmp(&right.family.to_string())
            .then(left.name.cmp(right.name))
            .then(left.location.path.cmp(&right.location.path))
            .then(left.location.line.cmp(&right.location.line))
    });

    match format {
        OutputFormat::Json => render_json(&items),
        OutputFormat::Csv => render_csv(&items),
        _ => Ok(render_human(&items)),
    }
}

fn render_json(items: &[InventoryItem]) -> anyhow::Result<String> {
    let summary = build_summary(items);
    let pqc_readiness = build_pqc_readiness(items);
    let report = InventoryReport {
        items,
        summary,
        pqc_readiness,
    };
    Ok(serde_json::to_string_pretty(&report)?)
}

fn render_csv(items: &[InventoryItem]) -> anyhow::Result<String> {
    let mut output =
        String::from("family,name,approval,replacement,note,matched_path,path,line,column\n");
    for item in items {
        output.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            item.family,
            escape_csv(item.name),
            item.approval,
            escape_csv(item.replacement.as_deref().unwrap_or("")),
            escape_csv(&item.note),
            escape_csv(&item.matched_path),
            escape_csv(&item.location.path.to_string_lossy()),
            item.location.line,
            item.location.column
        ));
    }
    Ok(output)
}

fn render_human(items: &[InventoryItem]) -> String {
    if items.is_empty() {
        return "no cryptographic primitives detected\n".to_string();
    }

    let mut output = String::new();
    output.push_str(&format!(
        "{:<10} {:<20} {:<12} {:<25} {}\n",
        "family", "primitive", "approval", "replacement", "location"
    ));
    output.push_str(&"-".repeat(90));
    output.push('\n');

    for item in items {
        output.push_str(&format!(
            "{:<10} {:<20} {:<12} {:<25} {}:{}:{}\n",
            item.family,
            item.name,
            item.approval,
            truncate(item.replacement.as_deref().unwrap_or("-"), 25),
            item.location.path.display(),
            item.location.line,
            item.location.column
        ));
    }

    let summary = build_summary(items);
    output.push_str(&format!("\ntotal: {}\n", summary.total));
    for (family, count) in &summary.by_family {
        output.push_str(&format!("  {family}: {count}\n"));
    }

    let pqc = build_pqc_readiness(items);
    output.push_str("\nPQC readiness\n");
    output.push_str(&format!("  score: {}%\n", pqc.score));
    output.push_str(&format!(
        "  quantum-safe: {}, vulnerable: {}, unknown: {}\n",
        pqc.quantum_safe_count, pqc.quantum_vulnerable_count, pqc.unknown_count
    ));
    if !pqc.vulnerable_items.is_empty() {
        output.push_str("  vulnerable items:\n");
        for item in &pqc.vulnerable_items {
            output.push_str(&format!(
                "    - {} ({}) at {}:{}:{}\n",
                item.name,
                item.family,
                item.location.path.display(),
                item.location.line,
                item.location.column
            ));
        }
    }

    output
}

fn build_summary(items: &[InventoryItem]) -> Summary {
    let mut by_family: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_approval: BTreeMap<String, usize> = BTreeMap::new();
    for item in items {
        *by_family.entry(item.family.to_string()).or_insert(0) += 1;
        *by_approval.entry(item.approval.to_string()).or_insert(0) += 1;
    }
    Summary {
        total: items.len(),
        by_family,
        by_approval,
    }
}

fn build_pqc_readiness(items: &[InventoryItem]) -> PqcReadiness<'_> {
    use crate::inventory::QuantumSafety;

    let safe = items
        .iter()
        .filter(|item| item.quantum_safety == QuantumSafety::QuantumSafe)
        .count();
    let vulnerable = items
        .iter()
        .filter(|item| item.quantum_safety == QuantumSafety::QuantumVulnerable)
        .count();
    let unknown = items
        .iter()
        .filter(|item| item.quantum_safety == QuantumSafety::Unknown)
        .count();
    let assessed = safe + vulnerable;

    let score = if assessed == 0 {
        100
    } else {
        ((safe as f64 / assessed as f64) * 100.0).round() as u8
    };

    let vulnerable_items: Vec<VulnerableItem<'_>> = items
        .iter()
        .filter(|item| item.quantum_safety == QuantumSafety::QuantumVulnerable)
        .map(|item| VulnerableItem {
            name: item.name,
            family: item.family.to_string(),
            location: &item.location,
        })
        .collect();

    PqcReadiness {
        score,
        assessed_count: assessed,
        quantum_safe_count: safe,
        quantum_vulnerable_count: vulnerable,
        unknown_count: unknown,
        vulnerable_items,
    }
}

fn escape_csv(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn truncate(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_string()
    } else {
        format!("{}...", &value[..max_len.saturating_sub(3)])
    }
}
