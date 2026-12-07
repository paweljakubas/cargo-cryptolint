use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;

use crate::ai::AiConfig;
use crate::finding::{Finding, Severity};
use crate::rules;
use crate::rules::import_blocklist::ImportBlocklistConfigEntry;

fn normalize_rule_key(key: &str) -> String {
    if key.contains('/') || rules::all().iter().any(|rule| rule.id() == key) {
        return key.to_string();
    }
    for rule in rules::all() {
        if rule.short_id() == key {
            return rule.id().to_string();
        }
    }
    key.to_string()
}

fn normalize_rule_map(map: HashMap<String, RuleEntry>) -> HashMap<String, RuleEntry> {
    map.into_iter()
        .map(|(key, value)| (normalize_rule_key(&key), value))
        .collect()
}

fn normalize_rule_config_map(map: HashMap<String, RuleConfig>) -> HashMap<String, RuleConfig> {
    map.into_iter()
        .map(|(key, value)| (normalize_rule_key(&key), value))
        .collect()
}

pub fn default_toml() -> String {
    let mut lines = vec![
        "# cargo-cryptolint policy file".to_string(),
        "#".to_string(),
        "# Rule severity: deny | warn | info | off".to_string(),
        "".to_string(),
        "[rules]".to_string(),
    ];

    for rule in rules::all() {
        let severity = match rule.default_severity() {
            Severity::Deny => "deny",
            Severity::Warn => "warn",
            Severity::Info => "info",
        };
        lines.push(format!("{:?} = {:?}", rule.id(), severity));
    }

    lines.extend([
        "".to_string(),
        "# Recommendation authority for cryptographic primitives.".to_string(),
        "# Built-in: nist-sp-800-131a (default), bsi, cnsa-2.0.".to_string(),
        "# Use 'file' to load a custom catalog instead.".to_string(),
        "#".to_string(),
        "# [recommendations]".to_string(),
        "# authority = \"nist-sp-800-131a\"".to_string(),
        "# file = \"crypto-catalog.toml\"".to_string(),
        "".to_string(),
        "# CI policy gates: fail the build if a severity count exceeds the threshold.".to_string(),
        "# Use with --baseline to gate on *new* findings only.".to_string(),
        "#".to_string(),
        "# [ci]".to_string(),
        "# deny = 0".to_string(),
        "# warn = 10".to_string(),
        "# info = 100".to_string(),
        "# new_deny = 0".to_string(),
        "# new_warn = 5".to_string(),
        "# new_info = 50".to_string(),
        "".to_string(),
        "# Allowlist a finding with justification and expiry (YYYY-MM-DD).".to_string(),
        "#".to_string(),
        "# [[allowlist]]".to_string(),
        "# rule = \"weak-hash/md5\"".to_string(),
        "# path = \"tests/fixtures/\"".to_string(),
        "# reason = \"Only used in test fixtures\"".to_string(),
        "# expires = \"2026-12-31\"".to_string(),
        "# ticket = \"SEC-123\"".to_string(),
    ]);

    lines.join("\n") + "\n"
}

pub fn write_default(path: &Path) -> Result<()> {
    fs::write(path, default_toml())
        .with_context(|| format!("cannot write default config to {}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleConfig {
    Off,
    Deny,
    Warn,
    Info,
}

impl RuleConfig {
    pub fn to_severity(self) -> Option<Severity> {
        match self {
            RuleConfig::Off => None,
            RuleConfig::Deny => Some(Severity::Deny),
            RuleConfig::Warn => Some(Severity::Warn),
            RuleConfig::Info => Some(Severity::Info),
        }
    }
}

#[derive(Debug, Clone)]
pub enum RuleEntry {
    Severity(RuleConfig),
    Params {
        severity: Option<RuleConfig>,
        params: HashMap<String, toml::Value>,
    },
}

impl<'de> Deserialize<'de> for RuleEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RuleEntryVisitor;

        impl<'de> serde::de::Visitor<'de> for RuleEntryVisitor {
            type Value = RuleEntry;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str(
                    "a rule severity string or a table with optional severity and parameters",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let severity =
                    RuleConfig::deserialize(serde::de::value::StrDeserializer::<E>::new(value))?;
                Ok(RuleEntry::Severity(severity))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut severity = None;
                let mut params = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "severity" {
                        severity = Some(map.next_value()?);
                    } else {
                        params.insert(key, map.next_value()?);
                    }
                }
                Ok(RuleEntry::Params { severity, params })
            }
        }

        deserializer.deserialize_any(RuleEntryVisitor)
    }
}

impl RuleEntry {
    pub fn severity(&self) -> Option<RuleConfig> {
        match self {
            RuleEntry::Severity(s) => Some(*s),
            RuleEntry::Params { severity, .. } => *severity,
        }
    }

    pub fn params(&self) -> Option<&HashMap<String, toml::Value>> {
        match self {
            RuleEntry::Severity(_) => None,
            RuleEntry::Params { params, .. } => Some(params),
        }
    }

    fn merge(base: RuleEntry, override_: RuleEntry) -> RuleEntry {
        let severity = override_.severity().or_else(|| base.severity());
        let mut params = base.params().cloned().unwrap_or_default();
        if let Some(overrides) = override_.params() {
            params.extend(overrides.clone());
        }
        RuleEntry::Params { severity, params }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllowlistEntry {
    pub rule: String,
    pub path: String,
    pub reason: Option<String>,
    pub expires: Option<String>,
    pub ticket: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExcludeRuleEntry {
    pub path: String,
    pub rules: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ContextConfig {
    #[serde(default)]
    pub production: HashMap<String, RuleConfig>,
    #[serde(default)]
    pub tests: HashMap<String, RuleConfig>,
    #[serde(default)]
    pub benches: HashMap<String, RuleConfig>,
    #[serde(default)]
    pub examples: HashMap<String, RuleConfig>,
}

#[derive(Debug, Default, Deserialize)]
pub struct GlobalConfig {
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub show_suppressed: bool,
    #[serde(default)]
    pub show_allowed: bool,
    #[serde(default)]
    pub ignore_suppressions: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct RecommendationsConfig {
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default)]
    pub file: Option<PathBuf>,
}

/// CI policy gates. Thresholds are inclusive: the gate fails if the observed
/// count is strictly greater than the configured value.
#[derive(Debug, Default, Deserialize, Clone, Copy)]
pub struct CiConfig {
    #[serde(default)]
    pub deny: Option<usize>,
    #[serde(default)]
    pub warn: Option<usize>,
    #[serde(default)]
    pub info: Option<usize>,
    #[serde(default)]
    pub new_deny: Option<usize>,
    #[serde(default)]
    pub new_warn: Option<usize>,
    #[serde(default)]
    pub new_info: Option<usize>,
}

impl CiConfig {
    /// Check active and (optionally) new counts against configured thresholds.
    /// Returns a human-readable reason if a gate is breached.
    pub fn check(
        &self,
        active: &SeverityCounts,
        new: &SeverityCounts,
        has_baseline: bool,
    ) -> Option<String> {
        if let Some(limit) = self.deny
            && active.deny > limit
        {
            return Some(format!(
                "CI gate breached: {deny} deny-level finding(s) exceed threshold {limit}",
                deny = active.deny
            ));
        }
        if let Some(limit) = self.warn
            && active.warn > limit
        {
            return Some(format!(
                "CI gate breached: {warn} warn-level finding(s) exceed threshold {limit}",
                warn = active.warn
            ));
        }
        if let Some(limit) = self.info
            && active.info > limit
        {
            return Some(format!(
                "CI gate breached: {info} info-level finding(s) exceed threshold {limit}",
                info = active.info
            ));
        }

        if has_baseline {
            if let Some(limit) = self.new_deny
                && new.deny > limit
            {
                return Some(format!(
                    "CI gate breached: {deny} new deny-level finding(s) exceed threshold {limit}",
                    deny = new.deny
                ));
            }
            if let Some(limit) = self.new_warn
                && new.warn > limit
            {
                return Some(format!(
                    "CI gate breached: {warn} new warn-level finding(s) exceed threshold {limit}",
                    warn = new.warn
                ));
            }
            if let Some(limit) = self.new_info
                && new.info > limit
            {
                return Some(format!(
                    "CI gate breached: {info} new info-level finding(s) exceed threshold {limit}",
                    info = new.info
                ));
            }
        }

        None
    }
}

/// Counts of findings by severity.
#[derive(Debug, Default, Clone, Copy)]
pub struct SeverityCounts {
    pub deny: usize,
    pub warn: usize,
    pub info: usize,
}

#[derive(Debug, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub rules: HashMap<String, RuleEntry>,
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
    #[serde(default, rename = "exclude-rules")]
    pub exclude_rules: Vec<ExcludeRuleEntry>,
    #[serde(default)]
    pub context: ContextConfig,
    #[serde(default)]
    pub global: GlobalConfig,
    #[serde(default, rename = "import-blocklist")]
    pub import_blocklist: Vec<ImportBlocklistConfigEntry>,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub recommendations: RecommendationsConfig,
    #[serde(default)]
    pub ci: CiConfig,
}

impl Config {
    pub fn load(explicit: Option<&Path>, manifest: Option<&Path>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::from_file(path);
        }

        if let Some(path) = Self::discover(manifest) {
            return Self::from_file(&path);
        }

        Ok(Self::default())
    }

    pub fn load_policy(name_or_path: &str) -> Result<Self> {
        let (content, label): (std::borrow::Cow<'static, str>, String) =
            if let Some(content) = builtin_policy(name_or_path) {
                (
                    std::borrow::Cow::Borrowed(content),
                    name_or_path.to_string(),
                )
            } else {
                let path = Path::new(name_or_path);
                let content = fs::read_to_string(path)
                    .with_context(|| format!("cannot read policy {}", path.display()))?;
                (
                    std::borrow::Cow::Owned(content),
                    path.to_string_lossy().to_string(),
                )
            };

        Self::from_source(&label, &content)
    }

    fn discover(manifest: Option<&Path>) -> Option<PathBuf> {
        const FILE_NAME: &str = "cargo-cryptolint.toml";

        if let Ok(cwd) = std::env::current_dir() {
            let candidate = cwd.join(FILE_NAME);
            if candidate.exists() {
                return Some(candidate);
            }
        }

        if let Some(manifest) = manifest
            && let Some(parent) = manifest.parent()
        {
            let candidate = parent.join(FILE_NAME);
            if candidate.exists() {
                return Some(candidate);
            }
        }

        None
    }

    fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        Self::from_source(&path.to_string_lossy(), &content)
    }

    fn from_source(label: &str, content: &str) -> Result<Self> {
        let mut config: Config =
            toml::from_str(content).with_context(|| format!("cannot parse config {label}"))?;

        config.rules = normalize_rule_map(config.rules);
        config.context.production = normalize_rule_config_map(config.context.production);
        config.context.tests = normalize_rule_config_map(config.context.tests);
        config.context.benches = normalize_rule_config_map(config.context.benches);
        config.context.examples = normalize_rule_config_map(config.context.examples);
        for entry in &mut config.allowlist {
            entry.rule = normalize_rule_key(&entry.rule);
        }
        for entry in &mut config.exclude_rules {
            entry.rules = entry
                .rules
                .iter()
                .map(|rule| {
                    if rule == "*" {
                        rule.clone()
                    } else {
                        normalize_rule_key(rule)
                    }
                })
                .collect();
        }

        if let Some(parent) = config.extends.take() {
            let parent_config = Self::load_policy(&parent)
                .with_context(|| format!("cannot load parent policy '{parent}' for {label}"))?;
            config = Self::merge(parent_config, config);
        }

        Ok(config)
    }

    pub fn merge(base: Config, override_: Config) -> Config {
        let mut rules = base.rules;
        for (rule, entry) in override_.rules {
            let merged = if let Some(base_entry) = rules.remove(&rule) {
                RuleEntry::merge(base_entry, entry)
            } else {
                entry
            };
            rules.insert(rule, merged);
        }

        let mut allowlist = base.allowlist;
        allowlist.extend(override_.allowlist);

        let mut exclude_rules = base.exclude_rules;
        exclude_rules.extend(override_.exclude_rules);

        let mut import_blocklist = base.import_blocklist;
        import_blocklist.extend(override_.import_blocklist);

        let ai = if override_.ai == AiConfig::default() {
            base.ai
        } else {
            override_.ai
        };

        Config {
            rules,
            allowlist,
            exclude_rules,
            context: merge_context(base.context, override_.context),
            global: override_.global,
            import_blocklist,
            ai,
            extends: None,
            recommendations: merge_recommendations(base.recommendations, override_.recommendations),
            ci: merge_ci(base.ci, override_.ci),
        }
    }

    pub fn context_severity(&self, rule_id: &str, context: &str) -> Option<Severity> {
        let map = match context {
            "production" => &self.context.production,
            "tests" => &self.context.tests,
            "benches" => &self.context.benches,
            "examples" => &self.context.examples,
            _ => return None,
        };
        map.get(rule_id).copied().and_then(RuleConfig::to_severity)
    }

    pub fn is_enabled(&self, rule_id: &str) -> bool {
        !matches!(
            self.rules.get(rule_id).and_then(RuleEntry::severity),
            Some(RuleConfig::Off)
        )
    }

    pub fn effective_severity(&self, rule_id: &str, default: Severity) -> Option<Severity> {
        match self.rules.get(rule_id).and_then(RuleEntry::severity) {
            Some(config) => config.to_severity(),
            None => Some(default),
        }
    }

    pub fn rule_params(&self, rule_id: &str) -> Option<&HashMap<String, toml::Value>> {
        self.rules.get(rule_id).and_then(RuleEntry::params)
    }

    pub fn rule_param<T: serde::de::DeserializeOwned>(
        &self,
        rule_id: &str,
        key: &str,
    ) -> Option<T> {
        self.rule_params(rule_id)?
            .get(key)
            .and_then(|value| T::deserialize(value.clone()).ok())
    }

    pub fn is_allowed(&self, finding: &Finding) -> bool {
        self.allowing_entry(finding).is_some()
    }

    pub fn is_excluded(&self, finding: &Finding) -> bool {
        let path = finding.location.path.to_string_lossy();
        for entry in &self.exclude_rules {
            let Ok(regex) = Regex::new(&entry.path) else {
                continue;
            };
            if !regex.is_match(&path) {
                continue;
            }
            if entry
                .rules
                .iter()
                .any(|rule| rule == "*" || rule == &finding.rule_id)
            {
                return true;
            }
        }
        false
    }

    pub fn allowing_entry(&self, finding: &Finding) -> Option<&AllowlistEntry> {
        let today = chrono::Local::now().date_naive();

        for entry in &self.allowlist {
            if entry.rule != finding.rule_id {
                continue;
            }
            if !path_matches(&entry.path, &finding.location.path.to_string_lossy()) {
                continue;
            }

            if let Some(expires) = &entry.expires
                && let Ok(date) = chrono::NaiveDate::parse_from_str(expires, "%Y-%m-%d")
                && date < today
            {
                continue;
            }

            return Some(entry);
        }

        None
    }
}

fn builtin_policy(name: &str) -> Option<&'static str> {
    match name {
        "default" => Some(include_str!("../policies/default.toml")),
        "nist-sp-800-131a" => Some(include_str!("../policies/nist-sp-800-131a.toml")),
        "nist-sp-800-57" => Some(include_str!("../policies/nist-sp-800-57.toml")),
        "pqc-ready" => Some(include_str!("../policies/pqc-ready.toml")),
        "ethereum-pqc" => Some(include_str!("../policies/ethereum-pqc.toml")),
        "bsi" | "bsi-tr02102-2" => Some(include_str!("../policies/bsi.toml")),
        "fips-140-3" => Some(include_str!("../policies/fips-140-3.toml")),
        "cnsa-2.0" => Some(include_str!("../policies/cnsa-2.0.toml")),
        "mozilla-modern" => Some(include_str!("../policies/mozilla-modern.toml")),
        "pci-dss-v4" | "pci-dss" => Some(include_str!("../policies/pci-dss-v4.toml")),
        "aerospace" => Some(include_str!("../policies/aerospace.toml")),
        "automotive" => Some(include_str!("../policies/automotive.toml")),
        "military" => Some(include_str!("../policies/military.toml")),
        _ => None,
    }
}

fn merge_recommendations(
    base: RecommendationsConfig,
    override_: RecommendationsConfig,
) -> RecommendationsConfig {
    RecommendationsConfig {
        authority: override_.authority.or(base.authority),
        file: override_.file.or(base.file),
    }
}

fn merge_ci(base: CiConfig, override_: CiConfig) -> CiConfig {
    CiConfig {
        deny: override_.deny.or(base.deny),
        warn: override_.warn.or(base.warn),
        info: override_.info.or(base.info),
        new_deny: override_.new_deny.or(base.new_deny),
        new_warn: override_.new_warn.or(base.new_warn),
        new_info: override_.new_info.or(base.new_info),
    }
}

fn merge_context(mut base: ContextConfig, override_: ContextConfig) -> ContextConfig {
    base.production.extend(override_.production);
    base.tests.extend(override_.tests);
    base.benches.extend(override_.benches);
    base.examples.extend(override_.examples);
    base
}

fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.ends_with('/') {
        path.starts_with(pattern)
    } else {
        path == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_toml_parses() {
        let config = Config::from_source("default", &default_toml()).unwrap();
        assert_eq!(
            config.rules.get("weak-hash/md5").unwrap().severity(),
            Some(RuleConfig::Deny)
        );
    }

    #[test]
    fn parse_string_rule_entry() {
        let config: Config = toml::from_str(
            r#"
[rules]
"weak-hash/md5" = "off"
"#,
        )
        .unwrap();
        assert_eq!(
            config.rules.get("weak-hash/md5").unwrap().severity(),
            Some(RuleConfig::Off)
        );
        assert!(
            config
                .rules
                .get("weak-hash/md5")
                .unwrap()
                .params()
                .is_none()
        );
    }

    #[test]
    fn parse_table_rule_entry_with_params() {
        let config: Config = toml::from_str(
            r#"
[rules]
"weak-rsa/key-size" = { severity = "deny", min_bits = 2048 }
"weak-cipher/des" = { min_bits = 128 }
"#,
        )
        .unwrap();
        assert_eq!(
            config.rules.get("weak-rsa/key-size").unwrap().severity(),
            Some(RuleConfig::Deny)
        );
        let params = config.rule_params("weak-rsa/key-size").unwrap();
        assert_eq!(params.get("min_bits").unwrap().as_integer(), Some(2048));

        assert_eq!(
            config.rules.get("weak-cipher/des").unwrap().severity(),
            None
        );
        let des_params = config.rule_params("weak-cipher/des").unwrap();
        assert_eq!(des_params.get("min_bits").unwrap().as_integer(), Some(128));
    }

    #[test]
    fn short_id_params_normalized_to_full_id() {
        let config = Config::from_source(
            "test",
            r#"
[rules]
CR005 = { severity = "deny", min_bits = 3072 }
"#,
        )
        .unwrap();
        assert!(config.rules.contains_key("weak-rsa/key-size"));
        assert_eq!(
            config.rule_param::<i64>("weak-rsa/key-size", "min_bits"),
            Some(3072)
        );
    }

    #[test]
    fn parse_recommendations_config() {
        let config: Config = toml::from_str(
            r#"
[recommendations]
authority = "bsi"
file = "custom-catalog.toml"
"#,
        )
        .unwrap();
        assert_eq!(config.recommendations.authority.as_deref(), Some("bsi"));
        assert_eq!(
            config
                .recommendations
                .file
                .as_ref()
                .unwrap()
                .file_name()
                .unwrap(),
            "custom-catalog.toml"
        );
    }

    #[test]
    fn off_rules_have_no_effective_severity() {
        let config = Config::from_source(
            "test",
            r#"
[rules]
"weak-hash/md5" = "off"

[context.production]
"weak-hash/md5" = "off"
"#,
        )
        .unwrap();

        assert!(!config.is_enabled("weak-hash/md5"));
        assert_eq!(
            config.effective_severity("weak-hash/md5", Severity::Deny),
            None
        );
        assert_eq!(config.context_severity("weak-hash/md5", "production"), None);
        assert_eq!(
            config.effective_severity("weak-hash/sha1", Severity::Warn),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn merge_preserves_and_overrides_params() {
        let base: Config = toml::from_str(
            r#"
[rules]
"weak-rsa/key-size" = { severity = "warn", min_bits = 2048, extra = "base" }
"#,
        )
        .unwrap();
        let override_: Config = toml::from_str(
            r#"
[rules]
"weak-rsa/key-size" = { severity = "deny", extra = "override" }
"#,
        )
        .unwrap();
        let merged = Config::merge(base, override_);
        let entry = merged.rules.get("weak-rsa/key-size").unwrap();
        assert_eq!(entry.severity(), Some(RuleConfig::Deny));
        let params = entry.params().unwrap();
        assert_eq!(params.get("min_bits").unwrap().as_integer(), Some(2048));
        assert_eq!(params.get("extra").unwrap().as_str(), Some("override"));
    }
}
