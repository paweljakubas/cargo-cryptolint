use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ItemExternCrate, ItemUse, UseTree};

use crate::config::{Config, RuleConfig};
use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule, short_id_for};
use crate::span::{location_and_snippet, span_text};

pub static IMPORT_BLOCKLIST: ImportBlocklist = ImportBlocklist;

pub struct ImportBlocklist;

impl Rule for ImportBlocklist {
    fn id(&self) -> &'static str {
        "import-blocklist/banned-crate"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let entries = match configured_entries(context.config) {
            Some(entries) => entries,
            None => return,
        };

        let mut visitor = ImportVisitor {
            context,
            findings,
            entries,
            occurrences: HashMap::new(),
        };
        visitor.visit_file(context.ast);
    }
}

fn configured_entries(config: &Config) -> Option<Vec<ImportBlocklistEntry>> {
    if config.import_blocklist.is_empty() {
        return None;
    }

    let entries: Vec<_> = config
        .import_blocklist
        .iter()
        .filter_map(|entry| {
            let severity = match entry.severity {
                Some(configured) => configured.to_severity()?,
                None => Severity::Warn,
            };
            Some(ImportBlocklistEntry {
                crate_name: entry.crate_name.clone(),
                severity,
                message: entry.message.clone().unwrap_or_else(|| {
                    format!("Importing the {} crate is banned", entry.crate_name)
                }),
                rule_id: entry
                    .rule_id
                    .clone()
                    .unwrap_or_else(|| format!("import-blocklist/{}", entry.crate_name)),
                cwe: entry.cwe.clone(),
            })
        })
        .collect();

    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ImportBlocklistConfigEntry {
    #[serde(rename = "crate")]
    pub crate_name: String,
    pub severity: Option<RuleConfig>,
    pub message: Option<String>,
    pub rule_id: Option<String>,
    pub cwe: Option<String>,
}

#[derive(Clone)]
struct ImportBlocklistEntry {
    crate_name: String,
    severity: Severity,
    message: String,
    rule_id: String,
    cwe: Option<String>,
}

struct ImportVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    entries: Vec<ImportBlocklistEntry>,
    occurrences: HashMap<(String, String), usize>,
}

impl<'ast> Visit<'ast> for ImportVisitor<'_, 'ast> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_crates_from_tree(&node.tree, &mut |name, span| {
            self.check_crate(name, span);
        });
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        self.check_crate(node.ident.to_string(), node.span());
        syn::visit::visit_item_extern_crate(self, node);
    }
}

impl ImportVisitor<'_, '_> {
    fn check_crate(&mut self, name: String, span: Span) {
        if let Some(entry) = self.entries.iter().find(|e| e.crate_name == name).cloned() {
            self.emit(span, &entry);
        }
    }

    fn emit(&mut self, span: Span, entry: &ImportBlocklistEntry) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let normalized = normalize_snippet(span_text(self.context.source, span));
        let occurrence = {
            let key = (entry.rule_id.clone(), normalized.clone());
            let value = self.occurrences.entry(key).or_insert(0);
            *value += 1;
            *value
        };

        let fingerprint = fingerprint(
            &entry.rule_id,
            self.context.package,
            self.context.path,
            "<import>",
            &normalized,
            occurrence,
        );

        let short_id = short_id_for(&entry.rule_id)
            .map(|s| s.to_string())
            .unwrap_or_default();

        self.findings.push(Finding {
            rule_id: entry.rule_id.clone(),
            short_id,
            severity: entry.severity,
            confidence: Confidence::High,
            cwe: entry.cwe.clone(),
            message: entry.message.clone(),
            attack: "The crate is on the policy blocklist and should not be used.".to_string(),
            help: "Remove the import and replace the dependency with an approved alternative."
                .to_string(),
            references: vec![],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

fn collect_crates_from_tree<F>(tree: &UseTree, consumer: &mut F)
where
    F: FnMut(String, Span),
{
    match tree {
        UseTree::Path(path) => {
            consumer(path.ident.to_string(), path.span());
            collect_crates_from_tree(&path.tree, consumer);
        }
        UseTree::Name(name) => {
            consumer(name.ident.to_string(), name.span());
        }
        UseTree::Rename(rename) => {
            consumer(rename.ident.to_string(), rename.span());
        }
        UseTree::Glob(glob) => {
            consumer("*".to_string(), glob.span());
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_crates_from_tree(item, consumer);
            }
        }
    }
}
