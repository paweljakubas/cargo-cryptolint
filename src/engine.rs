use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::cli::Cli;
use crate::config::Config;
use crate::context::FileContext;
use crate::discovery;
use crate::finding::{Finding, Severity};
use crate::rules;
use crate::rules::Rule;

#[derive(Debug)]
pub struct RuleSummary {
    pub id: String,
    pub default_severity: Severity,
    pub standards: &'static [&'static str],
}

#[derive(Debug)]
pub struct ScanOutcome {
    pub files_scanned: usize,
    pub parsed: usize,
    pub parse_errors: usize,
    pub findings: Vec<Finding>,
    pub allowed: Vec<Finding>,
    pub extra_rules: Vec<RuleSummary>,
}

pub fn scan(
    cli: &Cli,
    config: &Config,
    extra_rules: &[&dyn Rule],
    baseline: Option<&HashSet<String>>,
) -> Result<ScanOutcome> {
    let manifest = resolve_manifest(&cli.path, cli.manifest_path.as_deref())?;
    let files = discovery::discover(manifest.as_deref(), cli.include_tests, &cli.exclude)?;

    let extra_rule_summaries: Vec<RuleSummary> = extra_rules
        .iter()
        .map(|rule| RuleSummary {
            id: rule.id().to_string(),
            default_severity: rule.default_severity(),
            standards: rule.standards(),
        })
        .collect();

    let mut parsed = 0usize;
    let mut parse_errors = 0usize;
    let mut findings = Vec::new();
    let mut findings_active = Vec::new();
    let mut allowed = Vec::new();

    for file in &files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                parse_errors += 1;
                if !cli.quiet {
                    eprintln!("warning: cannot read {}: {error}", file.path.display());
                }
                continue;
            }
        };

        let ast = match syn::parse_file(&source) {
            Ok(ast) => ast,
            Err(error) => {
                parse_errors += 1;
                if !cli.quiet {
                    eprintln!("warning: cannot parse {}: {error}", file.path.display());
                }
                continue;
            }
        };

        parsed += 1;

        if cli.debug_files {
            println!(
                "{} ({} items) [{}]",
                file.path.display(),
                ast.items.len(),
                file.package
            );
        }

        let context = FileContext {
            path: &file.relative_path,
            source: &source,
            ast: &ast,
            package: &file.package,
            dependencies: file.dependencies.as_ref(),
        };

        for rule in rules::all()
            .iter()
            .copied()
            .chain(extra_rules.iter().copied())
        {
            if !config.is_enabled(rule.id()) {
                continue;
            }

            let start = findings.len();
            rule.check(&context, &mut findings);
            if let Some(configured) = config.rules.get(rule.id()).copied() {
                let severity = configured.to_severity();
                for finding in &mut findings[start..] {
                    finding.severity = severity;
                }
            }
            for finding in &mut findings[start..] {
                let ctx = classify_context(&finding.location.path);
                if let Some(severity) = config.context_severity(finding.rule_id.as_str(), ctx) {
                    finding.severity = severity;
                }
            }
        }
    }

    for finding in findings {
        if let Some(entry) = config.allowing_entry(&finding) {
            let mut allowed_finding = finding;
            allowed_finding.allowed = true;
            allowed_finding.allow_reason = entry.reason.clone();
            allowed_finding.allow_ticket = entry.ticket.clone();
            allowed_finding.allow_expires = entry.expires.clone();
            allowed.push(allowed_finding);
        } else if baseline.is_none_or(|set| !set.contains(&finding.fingerprint)) {
            findings_active.push(finding);
        }
    }

    findings_active.sort_by(|left, right| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(&right.rule_id))
    });
    allowed.sort_by(|left, right| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(&right.rule_id))
    });

    Ok(ScanOutcome {
        files_scanned: files.len(),
        parsed,
        parse_errors,
        findings: findings_active,
        allowed,
        extra_rules: extra_rule_summaries,
    })
}

fn classify_context(path: &Path) -> &'static str {
    let path_str = path.to_string_lossy();
    if path_str.starts_with("tests/") || path_str.contains("/tests/") {
        return "tests";
    }
    if path_str.starts_with("benches/") || path_str.contains("/benches/") {
        return "benches";
    }
    if path_str.starts_with("examples/") || path_str.contains("/examples/") {
        return "examples";
    }
    "production"
}

fn resolve_manifest(path: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(explicit) = explicit {
        if !explicit.exists() {
            anyhow::bail!("manifest not found: {}", explicit.display());
        }
        return Ok(Some(explicit.to_path_buf()));
    }

    if path == Path::new(".") {
        // Let cargo metadata search the current directory.
        return Ok(None);
    }

    let manifest = if path.is_dir() {
        path.join("Cargo.toml")
    } else {
        path.to_path_buf()
    };

    if !manifest.exists() {
        anyhow::bail!("manifest not found: {}", manifest.display());
    }

    Ok(Some(manifest))
}
