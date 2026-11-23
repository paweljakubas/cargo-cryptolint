#![allow(clippy::field_reassign_with_default)]

pub mod adversarial_harness;
pub mod ai;
pub mod baseline;
pub mod cli;
pub mod config;
pub mod context;
pub mod discovery;
pub mod engine;
pub mod finding;
pub mod fingerprint;
pub mod fix;
pub mod fuzz_harness;
pub mod inventory;
pub mod recommendations;
pub mod report;
pub mod rules;
pub mod span;
pub mod suppression;
pub mod threat_actor;
pub mod threat_intel;

use anyhow::{Context, Result};

use crate::ai::{FindingContext, provider_from_config};
use crate::cli::{Cli, OutputFormat};
use crate::config::{Config, SeverityCounts};
use crate::finding::Severity;
use crate::recommendations::Catalog;
use crate::report::package_diff;

pub fn run(cli: Cli) -> Result<u8> {
    if cli.init {
        let path = std::path::Path::new("cargo-cryptolint.toml");
        config::write_default(path)?;
        if !cli.quiet {
            println!("Created {}", path.display());
        }
        return Ok(0);
    }

    if let Some(packages) = cli.diff_packages.as_deref() {
        if packages.len() != 2 {
            anyhow::bail!("--diff-packages requires exactly two directories");
        }
        let report = package_diff::diff(&packages[0], &packages[1])?;
        print!("{report}");
        return Ok(0);
    }

    if cli.list_catalogs {
        println!("Built-in recommendation authorities:");
        for (authority, description) in crate::recommendations::BUILT_IN_DESCRIPTIONS {
            println!("  {:<20} {}", authority, description);
        }
        return Ok(0);
    }

    if let Some(dir) = &cli.generate_fuzz_harnesses {
        let paths = fuzz_harness::generate(
            dir,
            cli.manifest_path.as_deref(),
            cli.include_tests,
            &cli.exclude,
        )?;
        if !cli.quiet {
            if paths.is_empty() {
                println!("No fuzz/proptest targets generated; no matching functions found.");
            } else {
                println!("Generated fuzz/proptest harnesses:");
                for path in &paths {
                    println!("  {}", path.display());
                }
            }
        }
        return Ok(0);
    }

    if let Some(dir) = &cli.generate_adversarial_harnesses {
        let paths = adversarial_harness::generate(
            dir,
            cli.manifest_path.as_deref(),
            cli.include_tests,
            &cli.exclude,
        )?;
        if !cli.quiet {
            if paths.is_empty() {
                println!("No adversarial harnesses generated; no matching functions found.");
            } else {
                println!("Generated adversarial harnesses:");
                for path in &paths {
                    println!("  {}", path.display());
                }
            }
        }
        if cli.run_adversarial_tests {
            adversarial_harness::run(dir, cli.quiet)?;
        }
        return Ok(0);
    }

    let mut config = Config::load(cli.config.as_deref(), cli.manifest_path.as_deref())?;
    config.global.audit |= cli.audit;
    config.global.show_suppressed |= cli.show_suppressed;
    config.global.show_allowed |= cli.show_allowed;
    config.global.ignore_suppressions |= cli.ignore_suppressions;

    if let Some(provider) = cli.ai_provider.as_deref() {
        config.ai.provider = provider.to_string();
    }
    if let Some(model) = cli.ai_model.as_deref() {
        config.ai.model = model.to_string();
    }
    if let Some(base_url) = cli.ai_base_url.as_deref() {
        config.ai.base_url = base_url.to_string();
    }
    if cli.ai_api_key.is_some() {
        config.ai.api_key = cli.ai_api_key.clone();
    }
    if let Some(provider) = cli.ai_fallback_provider.as_deref() {
        config.ai.fallback_provider = Some(provider.to_string());
    }
    if let Some(model) = cli.ai_fallback_model.as_deref() {
        config.ai.fallback_model = Some(model.to_string());
    }
    if let Some(base_url) = cli.ai_fallback_base_url.as_deref() {
        config.ai.fallback_base_url = Some(base_url.to_string());
    }
    if cli.ai_fallback_api_key.is_some() {
        config.ai.fallback_api_key = cli.ai_fallback_api_key.clone();
    }

    if let Some(policy) = cli.policy.as_deref() {
        let policy_config = Config::load_policy(policy)
            .with_context(|| format!("cannot load policy '{policy}'"))?;
        config = Config::merge(policy_config, config);
    }

    if let Some(authority) = cli.recommendations.as_deref() {
        config.recommendations.authority = Some(authority.to_string());
    }
    if let Some(path) = cli.recommendations_file.as_deref() {
        config.recommendations.file = Some(path.to_path_buf());
    }

    let catalog = Catalog::load(
        config.recommendations.authority.as_deref(),
        config.recommendations.file.as_deref(),
    )
    .context("cannot load recommendation catalog")?;

    if cli.show_catalog {
        print!("{}", catalog.render());
        return Ok(0);
    }

    if cli.verbose > 0 {
        eprintln!(
            "info: using recommendation authority '{}'",
            catalog.authority
        );
    }

    let rules_pack = cli
        .rules_pack
        .as_deref()
        .map(rules::pack::RulesPack::load)
        .transpose()?;
    let pack_rules: Vec<_> = rules_pack
        .as_ref()
        .map(|pack| pack.rules())
        .unwrap_or_default();
    let pack_refs: Vec<&dyn rules::Rule> =
        pack_rules.iter().map(|r| r as &dyn rules::Rule).collect();

    let baseline = cli
        .baseline
        .as_deref()
        .map(baseline::load_fingerprints)
        .transpose()?;
    let mut outcome = engine::scan(&cli, &config, &pack_refs, baseline.as_ref(), &catalog)?;

    if let Some(profile) = cli.threat_actor.as_deref() {
        if let Err(error) = threat_actor::apply_profile(
            &mut outcome.findings,
            profile,
            cli.threat_actor_config.as_deref(),
        ) {
            if !cli.quiet {
                eprintln!("warning: cannot apply threat-actor profile: {error:#}");
            }
        } else {
            threat_actor::apply_profile(
                &mut outcome.allowed,
                profile,
                cli.threat_actor_config.as_deref(),
            )
            .ok();
            threat_actor::apply_profile(
                &mut outcome.suppressed,
                profile,
                cli.threat_actor_config.as_deref(),
            )
            .ok();
        }
    }

    threat_intel::enrich(
        &mut outcome.findings,
        cli.threat_intel_cache.as_deref(),
        cli.refresh_threat_intel,
        cli.quiet,
    );

    if let Some(path) = cli.audit_notes.as_deref() {
        apply_auditor_notes(&mut outcome, path)?;
    }

    if cli.ai_fix || cli.ai_explain {
        match provider_from_config(&config.ai) {
            Ok(provider) => {
                for finding in &mut outcome.findings {
                    let context = FindingContext {
                        rule_id: &finding.rule_id,
                        short_id: &finding.short_id,
                        severity: &finding.severity.to_string(),
                        confidence: &finding.confidence.to_string(),
                        cwe: finding.cwe.as_deref(),
                        message: &finding.message,
                        attack: &finding.attack,
                        help: &finding.help,
                        snippet: &finding.snippet,
                        language: "rust",
                    };
                    match provider.suggest(&context) {
                        Ok(suggestion) => {
                            if cli.ai_fix {
                                finding.ai_fix = suggestion.fix;
                            }
                            if cli.ai_explain {
                                finding.ai_explanation = suggestion.explanation;
                            }
                        }
                        Err(error) => {
                            if !cli.quiet {
                                eprintln!(
                                    "warning: AI suggestion failed for {}: {error:#}",
                                    finding.rule_id
                                );
                            }
                        }
                    }
                }
            }
            Err(error) => {
                if !cli.quiet {
                    eprintln!("warning: cannot initialize AI provider: {error:#}");
                }
            }
        }
    }

    if let Some(path) = &cli.write_baseline {
        let fingerprints: Vec<String> = outcome
            .findings
            .iter()
            .chain(outcome.baselined.iter())
            .map(|finding| finding.fingerprint.clone())
            .collect();
        baseline::write_fingerprints(path, &fingerprints)?;
        if !cli.quiet {
            println!(
                "Wrote {} fingerprint(s) to {}",
                fingerprints.len(),
                path.display()
            );
        }
        return Ok(0);
    }

    let project_path = cli
        .manifest_path
        .as_deref()
        .and_then(std::path::Path::parent)
        .unwrap_or(&cli.path)
        .to_path_buf();

    if cli.inventory {
        if !cli.quiet {
            print!(
                "{}",
                report::inventory::render(&outcome.inventory, cli.format)?
            );
        }
        return Ok(0);
    }

    if let Some(dir) = &cli.audit_package {
        let message = report::audit_package::write(dir, &outcome, &config, &catalog, &cli)?;
        if !cli.quiet {
            println!("{message}");
        }
        return Ok(0);
    }

    if matches!(cli.format, OutputFormat::DetectionRules) {
        let dir = report::detection_rules::write(&outcome, None::<&std::path::Path>)?;
        if !cli.quiet {
            println!("Wrote detection-rule pack to {}", dir.display());
        }
        return Ok(0);
    }

    if let Some(baseline_path) = &cli.verify_fixes {
        let verification = report::verify_fixes::verify(&outcome, baseline_path)?;
        if !cli.quiet {
            print!(
                "{}",
                report::verify_fixes::render(&verification, &outcome.findings)
            );
        }
        if !verification.remaining.is_empty() && !cli.no_fail {
            return Ok(1);
        }
        return Ok(0);
    }

    if cli.fix || cli.dry_run_fix {
        let base_dir = resolve_base_dir(&cli)?;
        fix::apply_or_dry_run(&outcome.findings, &base_dir, cli.dry_run_fix, cli.quiet)?;
    }

    if !cli.quiet {
        match cli.format {
            OutputFormat::Human => {
                print!(
                    "{}",
                    report::human::render(
                        &outcome.findings,
                        &outcome.allowed,
                        &outcome.suppressed,
                        &outcome.baselined,
                        &outcome.resolved,
                    )
                );
                print!(
                    "scanned {} files, parsed {}, {} errors; {} suppressed",
                    outcome.files_scanned,
                    outcome.parsed,
                    outcome.parse_errors,
                    outcome.suppressed.len()
                );
                if !outcome.baselined.is_empty() {
                    print!("; {} baselined", outcome.baselined.len());
                }
                if !outcome.resolved.is_empty() {
                    print!("; {} resolved since baseline", outcome.resolved.len());
                }
                println!();
            }
            OutputFormat::Json => {
                print!("{}", report::json::render(&outcome));
            }
            OutputFormat::Sarif => {
                print!("{}", report::sarif::render(&outcome));
            }
            OutputFormat::Csv => {
                print!("{}", report::csv::render(&outcome));
            }
            OutputFormat::Junit => {
                print!("{}", report::junit::render(&outcome));
            }
            OutputFormat::Github => {
                print!("{}", report::github::render(&outcome));
            }
            OutputFormat::Markdown => {
                print!("{}", report::markdown::render(&outcome));
            }
            OutputFormat::Compliance => {
                print!("{}", report::compliance::render(&outcome));
            }
            OutputFormat::Sigma => {
                print!("{}", report::sigma::render(&outcome));
            }
            OutputFormat::BlueTeam => {
                print!("{}", report::blue_team::render(&outcome));
            }
            OutputFormat::Maturity => {
                print!("{}", report::maturity::render(&outcome, &project_path));
            }
            OutputFormat::Migration => {
                print!(
                    "{}",
                    report::migration::render(&outcome.inventory, &outcome.findings, &catalog)
                );
            }
            OutputFormat::Attestation => {
                print!("{}", report::attestation::render(&outcome, &project_path));
            }
            OutputFormat::AttackTree => {
                print!("{}", report::attack_tree::render(&outcome, cli.tree_format));
            }
            OutputFormat::AttackGraph => {
                print!(
                    "{}",
                    report::attack_graph::render(&outcome, cli.graph_format)
                );
            }
            OutputFormat::D3fend => {
                print!("{}", report::d3fend::render(&outcome));
            }
            OutputFormat::EmulationPlan => {
                print!("{}", report::emulation_plan::render(&outcome));
            }
            OutputFormat::DetectionRules => {
                unreachable!("detection-rules is handled before the format match");
            }
            OutputFormat::PurpleTeam => {
                print!("{}", report::purple_team::render(&outcome));
            }
            OutputFormat::PurpleMetrics => {
                print!("{}", report::purple_metrics::render(&outcome));
            }
        }
    }

    let mut active_counts = severity_counts(&outcome.findings);
    let baselined_counts = severity_counts(&outcome.baselined);
    active_counts.deny += baselined_counts.deny;
    active_counts.warn += baselined_counts.warn;
    active_counts.info += baselined_counts.info;
    let new_counts = severity_counts(&outcome.findings);
    if let Some(reason) = config
        .ci
        .check(&active_counts, &new_counts, baseline.is_some())
    {
        eprintln!("error: {reason}");
        if !cli.no_fail {
            return Ok(1);
        }
    }

    let has_deny = outcome
        .findings
        .iter()
        .any(|finding| finding.severity == Severity::Deny);

    if has_deny && !cli.no_fail {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn severity_counts(findings: &[crate::finding::Finding]) -> SeverityCounts {
    let mut counts = SeverityCounts::default();
    for finding in findings {
        match finding.severity {
            Severity::Deny => counts.deny += 1,
            Severity::Warn => counts.warn += 1,
            Severity::Info => counts.info += 1,
        }
    }
    counts
}

fn apply_auditor_notes(
    outcome: &mut crate::engine::ScanOutcome,
    path: &std::path::Path,
) -> Result<()> {
    use std::collections::HashMap;

    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read audit notes {}", path.display()))?;
    let notes: HashMap<String, crate::finding::AuditorNote> =
        serde_json::from_str(&text).with_context(|| "cannot parse audit notes JSON")?;

    for finding in &mut outcome.findings {
        if let Some(note) = notes.get(&finding.fingerprint) {
            finding.auditor_note = Some(note.clone());
        }
    }
    for finding in &mut outcome.allowed {
        if let Some(note) = notes.get(&finding.fingerprint) {
            finding.auditor_note = Some(note.clone());
        }
    }
    for finding in &mut outcome.suppressed {
        if let Some(note) = notes.get(&finding.fingerprint) {
            finding.auditor_note = Some(note.clone());
        }
    }
    Ok(())
}

fn resolve_base_dir(cli: &Cli) -> Result<std::path::PathBuf> {
    if let Some(manifest) = &cli.manifest_path {
        return Ok(manifest
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf());
    }

    if cli.path.is_dir() {
        return Ok(cli.path.clone());
    }

    if cli.path.is_file() {
        return Ok(cli
            .path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf());
    }

    Ok(std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")))
}
