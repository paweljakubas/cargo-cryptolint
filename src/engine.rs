use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use rayon::prelude::*;
use syn::visit::Visit;

use crate::cli::Cli;
use crate::config::{Config, RuleEntry};
use crate::context::FileContext;
use crate::discovery::{self, DiscoveredFile};
use crate::finding::{Finding, Severity};
use crate::inventory::InventoryItem;
use crate::recommendations::Catalog;
use crate::rules;
use crate::rules::{NodeInterest, Rule};
use crate::suppression::SuppressionSet;

#[derive(Debug)]
pub struct RuleSummary {
    pub id: String,
    pub short_id: String,
    pub default_severity: Severity,
    pub standards: &'static [&'static str],
    pub cwe: Option<String>,
}

#[derive(Debug)]
pub struct ScanOutcome {
    pub files_scanned: usize,
    pub parsed: usize,
    pub parse_errors: usize,
    pub findings: Vec<Finding>,
    pub baselined: Vec<Finding>,
    pub allowed: Vec<Finding>,
    pub suppressed: Vec<Finding>,
    pub resolved: Vec<String>,
    pub extra_rules: Vec<RuleSummary>,
    pub inventory: Vec<InventoryItem>,
}

pub fn scan(
    cli: &Cli,
    config: &Config,
    extra_rules: &[&dyn Rule],
    baseline: Option<&HashSet<String>>,
    catalog: &Catalog,
) -> Result<ScanOutcome> {
    let manifest = resolve_manifest(&cli.path, cli.manifest_path.as_deref())?;
    let staged = if cli.pre_commit {
        Some(staged_files(&cli.path)?)
    } else {
        None
    };
    let files = discovery::discover(
        manifest.as_deref(),
        cli.include_tests,
        &cli.exclude,
        staged.as_ref(),
    )?;

    let extra_rule_summaries: Vec<RuleSummary> = extra_rules
        .iter()
        .map(|rule| RuleSummary {
            id: rule.id().to_string(),
            short_id: rule.short_id().to_string(),
            default_severity: rule.default_severity(),
            standards: rule.standards(),
            cwe: rule.cwe().map(|cwe| cwe.to_string()),
        })
        .collect();

    let rules: Vec<&dyn Rule> = rules::all()
        .iter()
        .copied()
        .chain(extra_rules.iter().copied())
        .collect();

    let outcomes: Vec<Option<FileOutcome>> = if cli.debug_files {
        files
            .iter()
            .map(|file| scan_file(file, cli, config, &rules, catalog))
            .collect()
    } else {
        files
            .par_iter()
            .map(|file| scan_file(file, cli, config, &rules, catalog))
            .collect()
    };

    let mut parsed = 0usize;
    let mut parse_errors = 0usize;
    let mut findings_active = Vec::new();
    let mut baselined = Vec::new();
    let mut allowed = Vec::new();
    let mut suppressed = Vec::new();
    let mut inventory = Vec::new();
    let mut current_fingerprints: HashSet<String> = HashSet::new();

    for outcome in outcomes.into_iter().flatten() {
        if outcome.parsed {
            parsed += 1;
        }
        if outcome.parse_error {
            parse_errors += 1;
        }
        if let Some(debug) = outcome.debug {
            print!("{debug}");
        }

        if !cli.quiet {
            for (line, reason) in &outcome.invalid_suppressions {
                eprintln!(
                    "warning: invalid suppression at {}:{line}: {reason}",
                    outcome.path.display()
                );
            }
        }

        suppressed.extend(outcome.suppressed);
        inventory.extend(outcome.inventory);

        for finding in outcome.findings {
            current_fingerprints.insert(finding.fingerprint.clone());
            if let Some(entry) = config.allowing_entry(&finding) {
                let mut allowed_finding = finding;
                allowed_finding.allowed = true;
                allowed_finding.allow_reason = entry.reason.clone();
                allowed_finding.allow_ticket = entry.ticket.clone();
                allowed_finding.allow_expires = entry.expires.clone();
                allowed.push(allowed_finding);
            } else if config.is_excluded(&finding) {
                // Dropped by path-based rule exclusion.
            } else if baseline.is_some_and(|set| set.contains(&finding.fingerprint)) {
                baselined.push(finding);
            } else {
                findings_active.push(finding);
            }
        }
    }

    let sort = |left: &Finding, right: &Finding| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(&right.rule_id))
    };
    findings_active.sort_by(sort);
    baselined.sort_by(sort);
    allowed.sort_by(sort);
    suppressed.sort_by(sort);

    if config.global.show_suppressed {
        findings_active.append(&mut suppressed);
        findings_active.sort_by(sort);
    }
    if config.global.show_allowed {
        findings_active.append(&mut allowed);
        findings_active.sort_by(sort);
    }

    let resolved = if cli.diff {
        baseline
            .map(|set| {
                set.iter()
                    .filter(|fp| !current_fingerprints.contains(*fp))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(ScanOutcome {
        files_scanned: files.len(),
        parsed,
        parse_errors,
        findings: findings_active,
        baselined,
        allowed,
        suppressed,
        resolved,
        extra_rules: extra_rule_summaries,
        inventory,
    })
}

struct FileOutcome {
    path: PathBuf,
    findings: Vec<Finding>,
    suppressed: Vec<Finding>,
    invalid_suppressions: Vec<(usize, crate::suppression::InvalidReason)>,
    inventory: Vec<InventoryItem>,
    parsed: bool,
    parse_error: bool,
    debug: Option<String>,
}

fn scan_file(
    file: &DiscoveredFile,
    cli: &Cli,
    config: &Config,
    rules: &[&dyn Rule],
    catalog: &Catalog,
) -> Option<FileOutcome> {
    let source = match fs::read_to_string(&file.path) {
        Ok(source) => source,
        Err(error) => {
            if !cli.quiet {
                eprintln!("warning: cannot read {}: {error}", file.path.display());
            }
            return Some(FileOutcome {
                path: file.path.clone(),
                findings: Vec::new(),
                suppressed: Vec::new(),
                invalid_suppressions: Vec::new(),
                inventory: Vec::new(),
                parsed: false,
                parse_error: true,
                debug: None,
            });
        }
    };

    let ast = match syn::parse_file(&source) {
        Ok(ast) => ast,
        Err(error) => {
            if !cli.quiet {
                eprintln!("warning: cannot parse {}: {error}", file.path.display());
            }
            return Some(FileOutcome {
                path: file.path.clone(),
                findings: Vec::new(),
                suppressed: Vec::new(),
                invalid_suppressions: Vec::new(),
                inventory: Vec::new(),
                parsed: false,
                parse_error: true,
                debug: None,
            });
        }
    };

    let debug = if cli.debug_files {
        Some(format!(
            "{} ({} items) [{}]\n",
            file.path.display(),
            ast.items.len(),
            file.package
        ))
    } else {
        None
    };

    let context = FileContext {
        path: &file.relative_path,
        source: &source,
        ast: &ast,
        package: &file.package,
        dependencies: file.dependencies.as_ref(),
        package_root: &file.package_root,
        workspace_root: &file.workspace_root,
        config,
        catalog,
    };

    let inventory = if cli.inventory || matches!(cli.format, crate::cli::OutputFormat::Migration) {
        crate::inventory::collect(&context, catalog)
    } else {
        Vec::new()
    };

    let present = PresentNodes::collect(&ast);
    let mut findings = Vec::new();

    for rule in rules {
        if !config.is_enabled(rule.id()) {
            continue;
        }

        if !present.matches(rule.interests().as_ref()) {
            continue;
        }

        let start = findings.len();
        rule.check(&context, &mut findings);
        if let Some(configured) = config.rules.get(rule.id()).and_then(RuleEntry::severity) {
            if let Some(severity) = configured.to_severity() {
                for finding in &mut findings[start..] {
                    finding.severity = severity;
                }
            }
        }
        for finding in &mut findings[start..] {
            let ctx = classify_context(&finding.location.path);
            if let Some(severity) = config.context_severity(finding.rule_id.as_str(), ctx) {
                finding.severity = severity;
            }
            finding.confidence = rule.confidence();
            if finding.short_id.is_empty() {
                finding.short_id = rule.short_id().to_string();
            }
            if finding.cwe.is_none() {
                finding.cwe = rule.cwe().map(|cwe| cwe.to_string());
            }
            if finding.exploit_scenario.is_empty() {
                finding.exploit_scenario = rule.exploit_scenario().to_string();
            }
            if finding.mitre_techniques.is_empty() {
                finding.mitre_techniques = rule
                    .mitre_techniques()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
            }
            if finding.sparta_techniques.is_empty() {
                finding.sparta_techniques = rule
                    .sparta_techniques()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
            }
            if finding.d3fend_techniques.is_empty() {
                finding.d3fend_techniques = rule
                    .d3fend_techniques()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
            }
            if finding.red_team_procedure.is_empty() {
                finding.red_team_procedure = rule.red_team_procedure().to_string();
            }
            if finding.cvss_vector.is_empty() {
                let (score, vector) = rule.cvss();
                finding.cvss_score = score;
                finding.cvss_vector = vector.to_string();
            }
            if finding.blue_team_recommendation.is_empty() {
                finding.blue_team_recommendation = rule.blue_team().to_string();
            }
            if finding.sdlc_recommendation.is_empty() {
                finding.sdlc_recommendation = rule.sdlc().to_string();
            }
        }
    }

    findings.retain(|finding| finding.confidence >= cli.min_confidence);

    if !cli.cwe.is_empty() {
        let wanted: std::collections::HashSet<String> =
            cli.cwe.iter().map(|cwe| cwe.to_lowercase()).collect();
        findings.retain(|finding| {
            finding
                .cwe
                .as_ref()
                .map(|cwe| wanted.contains(&cwe.to_lowercase()))
                .unwrap_or(false)
        });
    }

    if config.global.ignore_suppressions {
        return Some(FileOutcome {
            path: file.path.clone(),
            findings,
            suppressed: Vec::new(),
            invalid_suppressions: Vec::new(),
            inventory,
            parsed: true,
            parse_error: false,
            debug,
        });
    }

    let suppression_set = SuppressionSet::from_source(&source);
    let invalid_suppressions = suppression_set.invalid(
        cli.require_suppression_rules,
        cli.require_suppression_justification,
    );

    let mut active = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();
    for mut finding in findings {
        if let Some(suppression) = suppression_set.is_suppressed(
            finding.location.line,
            &finding.rule_id,
            cli.require_suppression_rules,
            cli.require_suppression_justification,
        ) {
            finding.suppressed = true;
            finding.suppression_kind = Some("inSource".to_string());
            finding.suppression_justification = suppression.justification.clone();
            suppressed.push(finding);
        } else {
            active.push(finding);
        }
    }

    Some(FileOutcome {
        path: file.path.clone(),
        findings: active,
        suppressed,
        invalid_suppressions,
        inventory,
        parsed: true,
        parse_error: false,
        debug,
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

#[derive(Debug, Default)]
struct PresentNodes {
    path: bool,
    expr_call: bool,
    expr_method_call: bool,
    local: bool,
    expr_assign: bool,
    signature: bool,
    item_struct: bool,
    item_enum: bool,
    item_union: bool,
}

impl PresentNodes {
    fn collect(file: &syn::File) -> Self {
        let mut collector = Self::default();
        collector.visit_file(file);
        collector
    }

    fn matches(&self, interests: &[NodeInterest]) -> bool {
        if interests.is_empty() {
            return true;
        }
        for interest in interests.iter() {
            match interest {
                NodeInterest::Any => return true,
                NodeInterest::Path if self.path => return true,
                NodeInterest::ExprCall if self.expr_call => return true,
                NodeInterest::ExprMethodCall if self.expr_method_call => return true,
                NodeInterest::Local if self.local => return true,
                NodeInterest::ExprAssign if self.expr_assign => return true,
                NodeInterest::Signature if self.signature => return true,
                NodeInterest::ItemStruct if self.item_struct => return true,
                NodeInterest::ItemEnum if self.item_enum => return true,
                NodeInterest::ItemUnion if self.item_union => return true,
                _ => {}
            }
        }
        false
    }
}

impl<'ast> Visit<'ast> for PresentNodes {
    fn visit_path(&mut self, _node: &'ast syn::Path) {
        self.path = true;
        // Keep visiting because deeper paths may matter for other detectors.
        syn::visit::visit_path(self, _node);
    }

    fn visit_expr_call(&mut self, _node: &'ast syn::ExprCall) {
        self.expr_call = true;
        syn::visit::visit_expr_call(self, _node);
    }

    fn visit_expr_method_call(&mut self, _node: &'ast syn::ExprMethodCall) {
        self.expr_method_call = true;
        syn::visit::visit_expr_method_call(self, _node);
    }

    fn visit_local(&mut self, _node: &'ast syn::Local) {
        self.local = true;
        syn::visit::visit_local(self, _node);
    }

    fn visit_expr_assign(&mut self, _node: &'ast syn::ExprAssign) {
        self.expr_assign = true;
        syn::visit::visit_expr_assign(self, _node);
    }

    fn visit_signature(&mut self, _node: &'ast syn::Signature) {
        self.signature = true;
        syn::visit::visit_signature(self, _node);
    }

    fn visit_item_struct(&mut self, _node: &'ast syn::ItemStruct) {
        self.item_struct = true;
        syn::visit::visit_item_struct(self, _node);
    }

    fn visit_item_enum(&mut self, _node: &'ast syn::ItemEnum) {
        self.item_enum = true;
        syn::visit::visit_item_enum(self, _node);
    }

    fn visit_item_union(&mut self, _node: &'ast syn::ItemUnion) {
        self.item_union = true;
        syn::visit::visit_item_union(self, _node);
    }
}

fn staged_files(dir: &std::path::Path) -> anyhow::Result<HashSet<std::path::PathBuf>> {
    use std::process::Command;

    let output = Command::new("git")
        .args(["diff", "--name-only", "--cached"])
        .current_dir(dir)
        .output()
        .map_err(|e| anyhow::anyhow!("failed to run git diff --cached: {e}"))?;

    if !output.status.success() {
        anyhow::bail!("git diff --cached exited with non-zero status");
    }

    let mut set = HashSet::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.ends_with(".rs") {
            set.insert(
                dir.join(line)
                    .canonicalize()
                    .unwrap_or_else(|_| dir.join(line)),
            );
        }
    }
    Ok(set)
}
