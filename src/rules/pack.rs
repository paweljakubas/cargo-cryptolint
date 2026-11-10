use std::collections::HashSet;
use std::fs;

use anyhow::{Context, Result};
use proc_macro2::Span;
use serde::Deserialize;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ItemUse, Path, UseTree};

use std::borrow::Cow;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

#[derive(Debug, Deserialize)]
pub struct RulesPack {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub rules: Vec<PackRuleEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PackRuleEntry {
    pub id: String,
    #[serde(default = "default_short_id")]
    pub short_id: String,
    #[serde(default = "default_severity")]
    pub severity: PackSeverity,
    #[serde(default = "default_confidence")]
    pub confidence: PackConfidence,
    pub message: String,
    #[serde(default)]
    pub attack: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub references: Vec<String>,
    pub matches: PackMatch,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackSeverity {
    Deny,
    Warn,
    Info,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackConfidence {
    Low,
    Medium,
    High,
}

fn default_severity() -> PackSeverity {
    PackSeverity::Warn
}

fn default_confidence() -> PackConfidence {
    PackConfidence::Medium
}

fn default_short_id() -> String {
    String::new()
}

impl PackSeverity {
    fn to_severity(self) -> Severity {
        match self {
            PackSeverity::Deny => Severity::Deny,
            PackSeverity::Warn => Severity::Warn,
            PackSeverity::Info => Severity::Info,
        }
    }
}

impl PackConfidence {
    fn to_confidence(self) -> Confidence {
        match self {
            PackConfidence::Low => Confidence::Low,
            PackConfidence::Medium => Confidence::Medium,
            PackConfidence::High => Confidence::High,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackMatch {
    Path {
        #[serde(rename = "crate")]
        crate_name: String,
        #[serde(rename = "type")]
        r#type: String,
    },
    Regex {
        pattern: String,
    },
}

impl RulesPack {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("cannot read rule pack {}", path.display()))?;
        let pack: RulesPack = toml::from_str(&content)
            .with_context(|| format!("cannot parse rule pack {}", path.display()))?;
        Ok(pack)
    }

    pub fn rules(&self) -> Vec<PackRule> {
        self.rules
            .iter()
            .map(|entry| PackRule {
                id: entry.id.clone(),
                short_id: if entry.short_id.is_empty() {
                    entry.id.clone()
                } else {
                    entry.short_id.clone()
                },
                severity: entry.severity.to_severity(),
                confidence: entry.confidence.to_confidence(),
                message: entry.message.clone(),
                attack: entry.attack.clone(),
                help: entry.help.clone(),
                references: entry.references.clone(),
                matches: entry.matches.clone(),
            })
            .collect()
    }
}

pub struct PackRule {
    id: String,
    short_id: String,
    severity: Severity,
    confidence: Confidence,
    message: String,
    attack: String,
    help: String,
    references: Vec<String>,
    matches: PackMatch,
}

impl Rule for PackRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn default_severity(&self) -> Severity {
        self.severity
    }

    fn confidence(&self) -> Confidence {
        self.confidence
    }

    fn short_id(&self) -> &str {
        &self.short_id
    }

    fn interests(&self) -> Cow<'static, [NodeInterest]> {
        match &self.matches {
            PackMatch::Path { .. } => Cow::Borrowed(&[NodeInterest::Path]),
            PackMatch::Regex { .. } => Cow::Borrowed(&[NodeInterest::Any]),
        }
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        match &self.matches {
            PackMatch::Path { crate_name, r#type } => {
                check_path(self, context, findings, crate_name, r#type)
            }
            PackMatch::Regex { pattern } => check_regex(self, context, findings, pattern),
        }
    }
}

fn check_path(
    rule: &PackRule,
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    crate_name: &str,
    type_name: &str,
) {
    let imports = ImportState::collect(context.ast, crate_name, type_name);
    let mut visitor = PathVisitor {
        context,
        rule,
        findings,
        crate_name: crate_name.to_string(),
        type_name: type_name.to_string(),
        imports,
        item_path: Vec::new(),
    };
    visitor.visit_file(context.ast);
}

fn check_regex(
    rule: &PackRule,
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    pattern: &str,
) {
    let regex = match regex::Regex::new(pattern) {
        Ok(regex) => regex,
        Err(error) => {
            if !context.source.is_empty() {
                eprintln!("warning: invalid regex in rule {}: {error}", rule.id);
            }
            return;
        }
    };

    for mat in regex.find_iter(context.source) {
        emit_regex(rule, context, findings, mat.start(), mat.end());
    }
}

struct PathVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    rule: &'a PackRule,
    findings: &'a mut Vec<Finding>,
    crate_name: String,
    type_name: String,
    imports: ImportState,
    item_path: Vec<String>,
}

impl<'a, 'ast> PathVisitor<'a, 'ast> {
    fn is_match(&self, path: &Path) -> bool {
        if path.segments.is_empty() {
            return false;
        }

        let first = path.segments.first().unwrap().ident.to_string();
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        let has_type = segments.iter().any(|segment| segment == &self.type_name);
        if !has_type {
            return false;
        }

        let crate_path = first == self.crate_name
            && (path.leading_colon.is_some()
                || self.imports.root
                || self.context.dependencies.contains(&self.crate_name));

        let imported_alias = self.imports.type_names.contains(&first);
        let glob_type = self.imports.glob && first == self.type_name;

        crate_path || imported_alias || glob_type
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }
}

impl<'ast> Visit<'ast> for PathVisitor<'_, 'ast> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        // Do not recurse into use statements; imports are handled separately.
        syn::visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if self.is_match(node) {
            emit(
                self.rule,
                self.context,
                self.findings,
                node.span(),
                Some(&self.current_item_path()),
            );
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.item_path.push(format!("struct {}", node.ident));
        syn::visit::visit_item_struct(self, node);
        self.item_path.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.item_path.push(format!("enum {}", node.ident));
        syn::visit::visit_item_enum(self, node);
        self.item_path.pop();
    }
}

#[derive(Debug, Default)]
struct ImportState {
    root: bool,
    type_names: HashSet<String>,
    glob: bool,
}

impl ImportState {
    fn collect(ast: &syn::File, crate_name: &str, type_name: &str) -> Self {
        let mut state = Self::default();

        for item in &ast.items {
            if let syn::Item::Use(item_use) = item {
                Self::collect_use(&item_use.tree, crate_name, type_name, &mut state, false);
            }
        }

        state
    }

    fn collect_use(
        tree: &UseTree,
        crate_name: &str,
        type_name: &str,
        state: &mut Self,
        root: bool,
    ) {
        match tree {
            UseTree::Path(path) => {
                let is_root = root || path.ident == crate_name;
                Self::collect_use(&path.tree, crate_name, type_name, state, is_root);
            }
            UseTree::Name(name) => {
                if root && name.ident == type_name {
                    state.type_names.insert(name.ident.to_string());
                }
            }
            UseTree::Rename(rename) => {
                if root && rename.ident == type_name {
                    state.type_names.insert(rename.rename.to_string());
                }
            }
            UseTree::Glob(_) => {
                if root {
                    state.glob = true;
                }
            }
            UseTree::Group(group) => {
                for tree in &group.items {
                    Self::collect_use(tree, crate_name, type_name, state, root);
                }
            }
        }
    }
}

fn emit(
    rule: &PackRule,
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    span: Span,
    item_path: Option<&str>,
) {
    let Some((location, snippet)) = location_and_snippet(context.source, span, context.path) else {
        return;
    };

    let normalized = normalize_snippet(span_text(context.source, span));
    let item_path = item_path.map_or_else(|| "<file>".to_string(), String::from);

    let fingerprint = fingerprint(
        rule.id(),
        context.package,
        context.path,
        &item_path,
        &normalized,
        1,
    );

    findings.push(Finding {
        rule_id: rule.id().to_string(),
        severity: rule.severity,
        confidence: rule.confidence,
        message: rule.message.clone(),
        attack: rule.attack.clone(),
        help: rule.help.clone(),
        references: rule.references.clone(),
        location,
        snippet,
        fingerprint,
        allowed: false,
        allow_reason: None,
        allow_ticket: None,
        allow_expires: None,
        fixes: Vec::new(),
        ..Finding::default()
    });
}

fn emit_regex(
    rule: &PackRule,
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    start_byte: usize,
    end_byte: usize,
) {
    if start_byte >= context.source.len() || end_byte > context.source.len() {
        return;
    }

    let snippet = context.source[start_byte..end_byte].to_string();
    let normalized = normalize_snippet(&snippet);

    let before = &context.source[..start_byte];
    let start_line = before.matches('\n').count() + 1;
    let start_column = before
        .rfind('\n')
        .map_or(before.len(), |idx| before.len() - idx - 1)
        + 1;

    let up_to_end = &context.source[..end_byte];
    let end_line = up_to_end.matches('\n').count() + 1;
    let end_column = up_to_end
        .rfind('\n')
        .map_or(up_to_end.len(), |idx| up_to_end.len() - idx - 1)
        + 1;

    let location = Location {
        path: context.path.to_path_buf(),
        line: start_line,
        column: start_column,
        end_line,
        end_column,
    };

    let fingerprint = fingerprint(
        rule.id(),
        context.package,
        context.path,
        "<regex>",
        &normalized,
        1,
    );

    findings.push(Finding {
        rule_id: rule.id().to_string(),
        severity: rule.severity,
        confidence: rule.confidence,
        message: rule.message.clone(),
        attack: rule.attack.clone(),
        help: rule.help.clone(),
        references: rule.references.clone(),
        location,
        snippet,
        fingerprint,
        allowed: false,
        allow_reason: None,
        allow_ticket: None,
        allow_expires: None,
        fixes: Vec::new(),
        ..Finding::default()
    });
}
