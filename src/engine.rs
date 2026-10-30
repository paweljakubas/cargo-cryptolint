use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::cli::Cli;
use crate::config::Config;
use crate::context::FileContext;
use crate::discovery;
use crate::finding::Finding;
use crate::rules;

#[derive(Debug)]
pub struct ScanOutcome {
    pub files_scanned: usize,
    pub parsed: usize,
    pub parse_errors: usize,
    pub findings: Vec<Finding>,
}

pub fn scan(cli: &Cli, config: &Config, baseline: Option<&HashSet<String>>) -> Result<ScanOutcome> {
    let manifest = resolve_manifest(&cli.path, cli.manifest_path.as_deref())?;
    let files = discovery::discover(manifest.as_deref(), cli.include_tests, &cli.exclude)?;

    let mut parsed = 0usize;
    let mut parse_errors = 0usize;
    let mut findings = Vec::new();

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

        for rule in rules::all() {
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
        }
    }

    findings.retain(|finding| !config.is_allowed(finding));

    if let Some(baseline) = baseline {
        findings.retain(|finding| !baseline.contains(&finding.fingerprint));
    }

    findings.sort_by(|left, right| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(right.rule_id))
    });

    Ok(ScanOutcome {
        files_scanned: files.len(),
        parsed,
        parse_errors,
        findings,
    })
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
