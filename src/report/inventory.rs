use std::collections::BTreeMap;

use serde::Serialize;

use crate::cli::OutputFormat;
use crate::inventory::InventoryItem;

#[derive(Serialize)]
struct InventoryReport<'a> {
    items: &'a [InventoryItem],
    summary: Summary,
}

#[derive(Serialize)]
struct Summary {
    total: usize,
    by_family: BTreeMap<String, usize>,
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
    let report = InventoryReport { items, summary };
    Ok(serde_json::to_string_pretty(&report)?)
}

fn render_csv(items: &[InventoryItem]) -> anyhow::Result<String> {
    let mut output = String::from("family,name,matched_path,path,line,column\n");
    for item in items {
        output.push_str(&format!(
            "{},{},{},{},{},{}\n",
            item.family,
            escape_csv(item.name),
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
        "{:<10} {:<20} {:<30} {}\n",
        "family", "primitive", "matched path", "location"
    ));
    output.push_str(&"-".repeat(80));
    output.push('\n');

    for item in items {
        output.push_str(&format!(
            "{:<10} {:<20} {:<30} {}:{}:{}\n",
            item.family,
            item.name,
            truncate(&item.matched_path, 30),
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

    output
}

fn build_summary(items: &[InventoryItem]) -> Summary {
    let mut by_family: BTreeMap<String, usize> = BTreeMap::new();
    for item in items {
        *by_family.entry(item.family.to_string()).or_insert(0) += 1;
    }
    Summary {
        total: items.len(),
        by_family,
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
