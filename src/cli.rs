use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::finding::Confidence;

#[derive(Debug, Parser)]
#[command(
    name = "cargo-cryptolint",
    bin_name = "cargo cryptolint",
    version,
    about = "Source-level cryptographic policy enforcement for Rust",
    long_about = None
)]
pub struct Cli {
    /// Package root or path to a Cargo.toml to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Path to a Cargo.toml (overrides PATH when set).
    #[arg(long)]
    pub manifest_path: Option<PathBuf>,

    /// Path to a cargo-cryptolint.toml config file.
    #[arg(short, long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Path to a previous SARIF or fingerprint-per-line baseline. Only new findings are reported.
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,

    /// Write fingerprints for the current active findings to a compact text baseline and exit.
    #[arg(long, value_name = "PATH")]
    pub write_baseline: Option<PathBuf>,

    /// Path to a baseline of fingerprints that should all be fixed. Reports fixed/remaining/new.
    #[arg(long, value_name = "PATH")]
    pub verify_fixes: Option<PathBuf>,

    /// When a baseline is provided, also report fingerprints that existed in the baseline but are no longer present.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub diff: bool,

    /// Policy file or built-in profile name to apply before project config.
    #[arg(long, value_name = "PATH|NAME")]
    pub policy: Option<String>,

    /// Path to a TOML rule pack defining additional custom rules.
    #[arg(long, value_name = "PATH")]
    pub rules_pack: Option<PathBuf>,

    /// Threat-actor profile used to re-score findings (ransomware, apt, insider, supply-chain).
    #[arg(long, value_name = "PROFILE")]
    pub threat_actor: Option<String>,

    /// Path to a TOML file overriding or adding threat-actor profiles.
    #[arg(long, value_name = "PATH")]
    pub threat_actor_config: Option<PathBuf>,

    /// Directory where cargo-fuzz and proptest harness stubs should be written.
    #[arg(long, value_name = "DIR")]
    pub generate_fuzz_harnesses: Option<PathBuf>,

    /// Directory where adversarial harness stubs (fuzz, proptest, fault injection,
    /// constant-time, randomness) should be written.
    #[arg(long, value_name = "DIR")]
    pub generate_adversarial_harnesses: Option<PathBuf>,

    /// Run any adversarial harnesses whose tools are present after generating them.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub run_adversarial_tests: bool,

    /// Recommendation authority for cryptographic primitives.
    #[arg(long, value_name = "AUTHORITY")]
    pub recommendations: Option<String>,

    /// Path to a custom recommendation catalog TOML file.
    #[arg(long, value_name = "PATH")]
    pub recommendations_file: Option<PathBuf>,

    /// List built-in recommendation authorities and exit.
    #[arg(long)]
    pub list_catalogs: bool,

    /// Display the configured recommendation catalog grouped by primitive family and exit.
    #[arg(long)]
    pub show_catalog: bool,

    /// Write a starter cargo-cryptolint.toml in the current directory and exit.
    #[arg(long)]
    pub init: bool,

    /// Include tests, examples, and benches in the scan.
    #[arg(long)]
    pub include_tests: bool,

    /// Exclude paths matching a gitignore-style glob (repeatable).
    #[arg(long = "exclude", value_name = "GLOB")]
    pub exclude: Vec<String>,

    /// Print every discovered source file with its parsed item count.
    #[arg(long)]
    pub debug_files: bool,

    /// Exit 0 even when deny-level findings are present.
    #[arg(long)]
    pub no_fail: bool,

    /// Apply safe mechanical fixes to source files.
    #[arg(long)]
    pub fix: bool,

    /// Print the fixes that would be applied without modifying files.
    #[arg(long)]
    pub dry_run_fix: bool,

    /// Suppress non-essential output.
    #[arg(short, long)]
    pub quiet: bool,

    /// Increase verbosity (repeatable).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    /// Emit a cryptographic inventory instead of findings.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub inventory: bool,

    /// Write a complete audit evidence package to the given directory.
    #[arg(long, value_name = "DIR")]
    pub audit_package: Option<PathBuf>,

    /// Compare two audit packages and print a Markdown diff.
    #[arg(long, value_names = ["OLD", "NEW"], num_args = 2)]
    pub diff_packages: Option<Vec<PathBuf>>,

    /// JSON file mapping fingerprints to auditor notes {"<fingerprint>": {"status": "...", "note": "..."}}.
    #[arg(long, value_name = "PATH")]
    pub audit_notes: Option<PathBuf>,

    /// Minimum confidence to report (low, medium, high).
    #[arg(long, value_enum, default_value_t = Confidence::Low)]
    pub min_confidence: Confidence,

    /// Report only findings matching these CWE codes (repeatable).
    #[arg(long = "cwe", value_name = "CWE")]
    pub cwe: Vec<String>,

    /// Require suppression annotations to list at least one rule ID.
    #[arg(long)]
    pub require_suppression_rules: bool,

    /// Require suppression annotations to include a justification after `--`.
    #[arg(long)]
    pub require_suppression_justification: bool,

    /// Enable extra/noisy audit-level checks.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub audit: bool,

    /// Show suppressed findings in the main report.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub show_suppressed: bool,

    /// Show allowlisted findings in the main report.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub show_allowed: bool,

    /// Ignore suppression annotations (treat all findings as active).
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub ignore_suppressions: bool,

    /// Scan only files staged in git (pre-commit hook mode).
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub pre_commit: bool,

    /// Include AI-suggested fixes in the report.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub ai_fix: bool,

    /// Include AI-generated explanations in the report.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub ai_explain: bool,

    /// AI provider to use (overrides config).
    #[arg(long, value_name = "NAME")]
    pub ai_provider: Option<String>,

    /// AI model to request (overrides config).
    #[arg(long, value_name = "MODEL")]
    pub ai_model: Option<String>,

    /// AI API base URL (overrides config).
    #[arg(long, value_name = "URL")]
    pub ai_base_url: Option<String>,

    /// AI API key (overrides config).
    #[arg(long, value_name = "KEY")]
    pub ai_api_key: Option<String>,

    /// AI fallback provider to use when the primary provider fails (overrides config).
    #[arg(long, value_name = "NAME")]
    pub ai_fallback_provider: Option<String>,

    /// AI fallback model to request (overrides config).
    #[arg(long, value_name = "MODEL")]
    pub ai_fallback_model: Option<String>,

    /// AI fallback API base URL (overrides config).
    #[arg(long, value_name = "URL")]
    pub ai_fallback_base_url: Option<String>,

    /// AI fallback API key (overrides config).
    #[arg(long, value_name = "KEY")]
    pub ai_fallback_api_key: Option<String>,

    /// Attack-tree output format.
    #[arg(long, value_enum, default_value_t = TreeFormat::Mermaid)]
    pub tree_format: TreeFormat,

    /// Attack-graph output format.
    #[arg(long, value_enum, default_value_t = GraphFormat::Mermaid)]
    pub graph_format: GraphFormat,

    /// Path to a CISA KEV / EPSS cache file.
    #[arg(long, value_name = "PATH")]
    pub threat_intel_cache: Option<PathBuf>,

    /// Refresh the threat-intel cache before scanning.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub refresh_threat_intel: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum TreeFormat {
    /// Mermaid `graph TD` syntax.
    #[default]
    Mermaid,
    /// Graphviz DOT syntax.
    Dot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum GraphFormat {
    /// Mermaid `graph TD` syntax.
    #[default]
    Mermaid,
    /// Graphviz DOT syntax.
    Dot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable, clippy-style diagnostics.
    #[default]
    Human,
    /// Plain JSON report.
    Json,
    /// SARIF v2.1.0 JSON.
    Sarif,
    /// CSV report with one row per finding.
    Csv,
    /// JUnit XML report with findings as test cases.
    Junit,
    /// GitHub Actions workflow annotations.
    Github,
    /// Markdown report suitable for documentation or CI artifacts.
    Markdown,
    /// Compliance matrix mapping findings to standards.
    Compliance,
    /// Sigma rules for SIEM detection derived from findings.
    Sigma,
    /// Markdown report tailored for blue-team detection and response.
    BlueTeam,
    /// Markdown codebase security maturity scorecard.
    Maturity,
    /// Markdown crypto-agility migration plan.
    Migration,
    /// Markdown one-page attestation summary.
    Attestation,
    /// Attack tree in Mermaid or DOT.
    AttackTree,
    /// Attack graph in Mermaid or DOT.
    AttackGraph,
    /// D3FEND countermeasure matrix.
    D3fend,
    /// Red-team adversary emulation plan in YAML.
    EmulationPlan,
    /// Linux detection-rule pack (Sigma, Suricata, YARA, osquery, auditd, eBPF).
    DetectionRules,
    /// Purple-team playbook in Markdown.
    PurpleTeam,
    /// Continuous purple-team metrics in JSON.
    PurpleMetrics,
}
