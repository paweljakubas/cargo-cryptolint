use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::cli::{Cli, OutputFormat};
use crate::config::Config;
use crate::engine::ScanOutcome;
use crate::finding::Severity;
use crate::inventory::InventoryItem;
use crate::recommendations::Catalog;
use crate::report::SCHEMA_VERSION;
use crate::rules;

/// Writes a complete audit evidence package to `dir`.
///
/// The package contains:
/// - `findings.json` / `findings.md` — active findings in JSON and Markdown.
/// - `inventory.json` / `inventory.csv` — cryptographic primitive inventory.
/// - `summary.md` — human-readable audit summary with counts, authority, policy.
/// - `ir-summary.md` — incident-response snapshot with weak spots and key-material locations.
/// - `maturity-scorecard.md` — codebase security maturity scorecard.
/// - `rule-coverage.json` — which rules ran, their configured severity, and metadata.
/// - `catalog.md` — the configured recommendation catalog.
/// - `metadata.json` — reproducibility metadata for the audit run.
pub fn write(
    dir: &Path,
    outcome: &ScanOutcome,
    config: &Config,
    catalog: &Catalog,
    cli: &Cli,
) -> Result<String> {
    fs::create_dir_all(dir)
        .with_context(|| format!("cannot create audit package directory {dir:?}"))?;

    write_file(dir, "findings.json", crate::report::json::render(outcome))?;
    write_file(dir, "findings.md", crate::report::markdown::render(outcome))?;
    write_file(
        dir,
        "inventory.json",
        crate::report::inventory::render(&outcome.inventory, OutputFormat::Json)?,
    )?;
    write_file(
        dir,
        "inventory.csv",
        crate::report::inventory::render(&outcome.inventory, OutputFormat::Csv)?,
    )?;
    write_file(dir, "rule-coverage.json", rule_coverage_json(config))?;
    write_file(
        dir,
        "dependencies.json",
        dependencies_json(project_path(cli)),
    )?;
    write_file(dir, "catalog.md", catalog.render())?;
    write_file(
        dir,
        "metadata.json",
        serde_json::to_string_pretty(&run_metadata(cli)).unwrap_or_default(),
    )?;
    write_file(dir, "summary.md", summary_md(outcome, config, catalog, cli))?;
    write_file(dir, "ir-summary.md", ir_summary_md(outcome, cli))?;
    write_file(
        dir,
        "maturity-scorecard.md",
        crate::report::maturity::render(outcome, project_path(cli)),
    )?;

    Ok(format!("Wrote audit package to {}", dir.display()))
}

fn write_file(dir: &Path, name: &str, content: String) -> Result<()> {
    let path = dir.join(name);
    fs::write(&path, content).with_context(|| format!("cannot write {}", path.display()))
}

#[derive(Serialize)]
struct RuleCoverageEntry {
    id: String,
    short_id: String,
    enabled: bool,
    default_severity: String,
    effective_severity: String,
    confidence: String,
    cwe: Option<String>,
    standards: Vec<String>,
}

fn rule_coverage_json(config: &Config) -> String {
    let mut entries: Vec<RuleCoverageEntry> = rules::all()
        .iter()
        .map(|rule| RuleCoverageEntry {
            id: rule.id().to_string(),
            short_id: rule.short_id().to_string(),
            enabled: config.is_enabled(rule.id()),
            default_severity: rule.default_severity().to_string(),
            effective_severity: config
                .effective_severity(rule.id(), rule.default_severity())
                .map(|severity| severity.to_string())
                .unwrap_or_else(|| "off".to_string()),
            confidence: rule.confidence().to_string(),
            cwe: rule.cwe().map(|s| s.to_string()),
            standards: rule.standards().iter().map(|s| s.to_string()).collect(),
        })
        .collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    serde_json::to_string_pretty(&entries).unwrap_or_default()
}

fn summary_md(outcome: &ScanOutcome, config: &Config, catalog: &Catalog, cli: &Cli) -> String {
    let mut output = String::new();
    output.push_str("# Cryptographic Audit Evidence Package\n\n");

    output.push_str("## Project\n\n");
    output.push_str(&format!(
        "- **scanned path**: `{}`\n",
        project_path(cli).display()
    ));
    if let Some(manifest) = &cli.manifest_path {
        output.push_str(&format!("- **manifest**: `{}`\n", manifest.display()));
    }
    output.push_str(&format!(
        "- **generated**: {}\n",
        chrono::Local::now().to_rfc3339()
    ));

    let meta = run_metadata(cli);
    output.push_str(&format!(
        "- **tool**: `{}` v{}\n",
        meta.tool_name, meta.tool_version
    ));
    output.push_str(&format!(
        "- **schema version**: `{}`\n",
        meta.schema_version
    ));
    output.push_str(&format!("- **command**: `{}`\n", meta.command));
    if let Some(commit) = &meta.git_commit {
        output.push_str(&format!("- **git commit**: `{}`\n", commit));
    }
    if let Some(rustc) = &meta.rustc_version {
        output.push_str(&format!("- **rustc**: {}\n", rustc));
    }
    if let Some(url) = &meta.ci_run_url {
        output.push_str(&format!("- **CI run**: {}\n", url));
    }

    output.push_str("\n## Policy / Authority\n\n");
    output.push_str(&format!("- **authority**: `{}`\n", catalog.authority));
    if let Some(policy) = &cli.policy {
        output.push_str(&format!("- **policy**: `{}`\n", policy));
    } else {
        output.push_str("- **policy**: default\n");
    }
    if config.recommendations.file.is_some() {
        output.push_str("- **custom catalog**: yes\n");
    }

    let counts = counts(outcome);
    output.push_str("\n## Findings Summary\n\n");
    output.push_str(&format!(
        "| Severity | Count |\n|----------|-------|\n| deny | {} |\n| warn | {} |\n| info | {} |\n| total | {} |\n",
        counts.deny, counts.warn, counts.info, counts.total
    ));
    if !outcome.allowed.is_empty() {
        output.push_str(&format!(
            "\n- **allowlisted findings**: {}\n",
            outcome.allowed.len()
        ));
    }
    if !outcome.suppressed.is_empty() {
        output.push_str(&format!(
            "\n- **suppressed findings**: {}\n",
            outcome.suppressed.len()
        ));
    }
    if !outcome.resolved.is_empty() {
        output.push_str(&format!(
            "\n- **resolved since baseline**: {}\n",
            outcome.resolved.len()
        ));
    }

    output.push_str("\n## Inventory Summary\n\n");
    let inv_summary = inventory_summary(&outcome.inventory);
    output.push_str(&format!("- **total primitives**: {}\n", inv_summary.total));
    output.push_str("- **by family**:\n");
    for (family, count) in &inv_summary.by_family {
        output.push_str(&format!("  - {family}: {count}\n"));
    }
    output.push_str("- **by approval**:\n");
    for (approval, count) in &inv_summary.by_approval {
        output.push_str(&format!("  - {approval}: {count}\n"));
    }
    output.push_str(&format!(
        "- **PQC readiness score**: {}%\n",
        inv_summary.pqc_score
    ));

    output.push_str("\n## Files Scanned\n\n");
    output.push_str(&format!(
        "- **files scanned**: {}\n- **parsed**: {}\n- **parse errors**: {}\n",
        outcome.files_scanned, outcome.parsed, outcome.parse_errors
    ));

    let deps = dependencies(project_path(cli));
    output.push_str("\n## Supply Chain\n\n");
    output.push_str(&format!("- **Cargo.lock packages**: {}\n", deps.len()));

    output.push('\n');
    output.push_str(&crate::report::risk_narrative::render(outcome));

    output.push_str("\n## Package Contents\n\n");
    output.push_str("- `metadata.json` — reproducibility metadata for this audit run.\n");
    output.push_str("- `findings.json` / `findings.md` — active findings.\n");
    output.push_str("- `dependencies.json` — Cargo.lock package list captured at audit time.\n");
    output.push_str("- `inventory.json` / `inventory.csv` — cryptographic primitive inventory.\n");
    output.push_str("- `rule-coverage.json` — enabled/disabled rule metadata.\n");
    output.push_str("- `catalog.md` — configured recommendation catalog.\n");
    output.push_str("- `summary.md` — this file.\n");

    output
}

fn project_path(cli: &Cli) -> &Path {
    cli.manifest_path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(&cli.path)
}

fn ir_summary_md(outcome: &ScanOutcome, cli: &Cli) -> String {
    let mut output = String::new();
    output.push_str("# Incident Response Cryptographic Snapshot\n\n");

    let meta = run_metadata(cli);
    output.push_str("## Audit metadata\n\n");
    output.push_str(&format!(
        "- **tool**: `{}` v{}\n",
        meta.tool_name, meta.tool_version
    ));
    output.push_str(&format!(
        "- **schema version**: `{}`\n",
        meta.schema_version
    ));
    output.push_str(&format!("- **generated**: {}\n", meta.generated_at));
    output.push_str(&format!("- **scanned path**: `{}`\n", meta.scanned_path));
    if let Some(commit) = &meta.git_commit {
        output.push_str(&format!("- **git commit**: `{}`\n", commit));
    }

    output.push_str("\n## Crypto inventory summary\n\n");
    let inv = inventory_summary(&outcome.inventory);
    output.push_str(&format!("- **total primitives**: {}\n", inv.total));
    output.push_str("- **by family**:\n");
    for (family, count) in &inv.by_family {
        output.push_str(&format!("  - {family}: {count}\n"));
    }
    output.push_str("- **by approval**:\n");
    for (approval, count) in &inv.by_approval {
        output.push_str(&format!("  - {approval}: {count}\n"));
    }
    output.push_str(&format!("- **PQC readiness score**: {}%\n", inv.pqc_score));

    output.push_str("\n## Weak spots\n\n");
    let counts = counts(outcome);
    output.push_str(&format!(
        "- **active findings**: {} ({} deny, {} warn, {} info)\n",
        counts.total, counts.deny, counts.warn, counts.info
    ));
    if !outcome.findings.is_empty() {
        output.push_str("\n| Rule | Severity | Location |\n|---|---|---|\n");
        for finding in &outcome.findings {
            output.push_str(&format!(
                "| `{}` | {} | `{}:{}` |\n",
                finding.rule_id,
                finding.severity,
                finding.location.path.display(),
                finding.location.line
            ));
        }
    }

    output.push_str("\n## Key-material file locations\n\n");
    let key_files = key_material_locations(outcome, cli);
    if key_files.is_empty() {
        output.push_str("No secret-handling files identified.\n");
    } else {
        for path in &key_files {
            output.push_str(&format!("- `{}`\n", path.display()));
        }
    }

    output.push_str("\n## Supply-chain snapshot\n\n");
    let deps = dependencies(project_path(cli));
    output.push_str(&format!("- **Cargo.lock packages**: {}\n", deps.len()));
    if !deps.is_empty() {
        output.push_str("\n| Name | Version |\n|---|---|\n");
        for dep in deps {
            output.push_str(&format!("| {} | {} |\n", dep.name, dep.version));
        }
    }

    output.push_str("\n## Response checklist\n\n");
    output.push_str("- [ ] Confirm all `deny` findings are true positives.\n");
    output.push_str("- [ ] Rotate any exposed keys or credentials.\n");
    output.push_str("- [ ] Patch or replace vulnerable/deprecated crypto dependencies.\n");
    output.push_str("- [ ] Review key-material files for unauthorized access.\n");
    output.push_str("- [ ] Attach this package to the incident ticket.\n");

    output
}

fn key_material_locations(outcome: &ScanOutcome, cli: &Cli) -> Vec<std::path::PathBuf> {
    let mut locations: Vec<std::path::PathBuf> = outcome
        .findings
        .iter()
        .filter(|f| {
            f.rule_id.contains("secret")
                || f.rule_id.contains("hardcoded")
                || f.rule_id.contains("key")
        })
        .map(|f| f.location.path.clone())
        .collect();

    // Also scan for files whose names suggest key material.
    let root = project_path(cli);
    if let Ok(files) = walk_key_files(root) {
        for path in files {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            if stem.contains("key")
                || stem.contains("secret")
                || stem.contains("private")
                || stem.contains("passwd")
                || stem.contains("password")
                || stem.contains("credential")
            {
                locations.push(path);
            }
        }
    }

    locations.sort();
    locations.dedup();
    locations
}

fn walk_key_files(root: &Path) -> Result<Vec<std::path::PathBuf>, std::io::Error> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                // Skip common dependency and build directories.
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name == "target" || name == ".git" {
                    continue;
                }
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}

struct Counts {
    deny: usize,
    warn: usize,
    info: usize,
    total: usize,
}

fn counts(outcome: &ScanOutcome) -> Counts {
    let mut deny = 0;
    let mut warn = 0;
    let mut info = 0;
    for finding in &outcome.findings {
        match finding.severity {
            Severity::Deny => deny += 1,
            Severity::Warn => warn += 1,
            Severity::Info => info += 1,
        }
    }
    Counts {
        deny,
        warn,
        info,
        total: outcome.findings.len(),
    }
}

struct InventorySummary {
    total: usize,
    by_family: BTreeMap<String, usize>,
    by_approval: BTreeMap<String, usize>,
    pqc_score: u8,
}

fn inventory_summary(items: &[InventoryItem]) -> InventorySummary {
    let mut by_family: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_approval: BTreeMap<String, usize> = BTreeMap::new();
    for item in items {
        *by_family.entry(item.family.to_string()).or_insert(0) += 1;
        *by_approval.entry(item.approval.to_string()).or_insert(0) += 1;
    }
    let safe = items
        .iter()
        .filter(|item| item.quantum_safety == crate::inventory::QuantumSafety::QuantumSafe)
        .count();
    let vulnerable = items
        .iter()
        .filter(|item| item.quantum_safety == crate::inventory::QuantumSafety::QuantumVulnerable)
        .count();
    let assessed = safe + vulnerable;
    let pqc_score = if assessed == 0 {
        100
    } else {
        ((safe as f64 / assessed as f64) * 100.0).round() as u8
    };
    InventorySummary {
        total: items.len(),
        by_family,
        by_approval,
        pqc_score,
    }
}

#[derive(Serialize)]
struct RunMetadata {
    tool_name: String,
    tool_version: String,
    schema_version: String,
    command: String,
    scanned_path: String,
    manifest_path: Option<String>,
    generated_at: String,
    git_commit: Option<String>,
    rustc_version: Option<String>,
    ci_run_url: Option<String>,
}

fn run_metadata(cli: &Cli) -> RunMetadata {
    let scanned = project_path(cli);
    RunMetadata {
        tool_name: env!("CARGO_PKG_NAME").to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        command: std::env::args().collect::<Vec<_>>().join(" "),
        scanned_path: scanned.display().to_string(),
        manifest_path: cli.manifest_path.as_ref().map(|p| p.display().to_string()),
        generated_at: chrono::Local::now().to_rfc3339(),
        git_commit: git_commit(scanned),
        rustc_version: rustc_version(),
        ci_run_url: ci_run_url(),
    }
}

fn git_commit(dir: &Path) -> Option<String> {
    Command::new("git")
        .arg("rev-parse")
        .arg("HEAD")
        .current_dir(dir)
        .output()
        .ok()
        .and_then(|out| {
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                None
            }
        })
}

fn rustc_version() -> Option<String> {
    Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| {
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                None
            }
        })
}

fn ci_run_url() -> Option<String> {
    if let Ok(run_id) = std::env::var("GITHUB_RUN_ID") {
        if let (Ok(repo), Ok(server_url)) = (
            std::env::var("GITHUB_REPOSITORY"),
            std::env::var("GITHUB_SERVER_URL"),
        ) {
            return Some(format!("{server_url}/{repo}/actions/runs/{run_id}"));
        }
    }
    if let Ok(build_url) = std::env::var("CI_JOB_URL") {
        return Some(build_url);
    }
    None
}

#[derive(serde::Deserialize, serde::Serialize)]
struct LockPackage {
    name: String,
    version: String,
}

#[derive(serde::Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockPackage>,
}

fn dependencies_json(dir: &Path) -> String {
    let deps = dependencies(dir);
    serde_json::to_string_pretty(&deps).unwrap_or_default()
}

fn dependencies(dir: &Path) -> Vec<LockPackage> {
    let lock_path = dir.join("Cargo.lock");
    if let Ok(source) = fs::read_to_string(&lock_path) {
        if let Ok(lockfile) = toml::from_str::<Lockfile>(&source) {
            return lockfile.package;
        }
    }
    Vec::new()
}
