use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ItemEnum, ItemStruct, ItemUnion};

use crate::context::FileContext;
use crate::finding::{Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static INSECURE_DEBUG: InsecureDebug = InsecureDebug;

pub struct InsecureDebug;

impl Rule for InsecureDebug {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-debug"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = InsecureDebugVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
        };

        visitor.visit_file(context.ast);
    }
}

struct InsecureDebugVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
}

impl InsecureDebugVisitor<'_, '_> {
    fn is_secret_like(name: &str) -> bool {
        let lower = name.to_lowercase();
        lower.contains("secret")
            || lower.contains("privatekey")
            || lower.contains("privkey")
            || lower.contains("password")
            || lower.contains("seed")
            || lower.contains("mnemonic")
    }

    fn derives_debug(attrs: &[syn::Attribute]) -> bool {
        for attr in attrs {
            if !attr.path().is_ident("derive") {
                continue;
            }
            let Some(list) = attr.meta.require_list().ok() else {
                continue;
            };
            if list
                .tokens
                .to_string()
                .split(',')
                .any(|part| part.trim() == "Debug")
            {
                return true;
            }
        }

        false
    }

    fn check_item(&mut self, span: Span, name: &str, attrs: &[syn::Attribute]) {
        if !Self::is_secret_like(name) {
            return;
        }
        if !Self::derives_debug(attrs) {
            return;
        }
        self.emit(span, name);
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, name: &str) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let mut normalized = normalize_snippet(span_text(self.context.source, span));
        if normalized.is_empty() {
            normalized = normalize_snippet(&snippet);
        }

        let item_path = self.current_item_path();
        let occurrence = {
            let key = (item_path.clone(), normalized.clone());
            let value = self.occurrences.entry(key).or_insert(0);
            *value += 1;
            *value
        };

        let fingerprint = fingerprint(
            "secret-lifecycle/insecure-debug",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "secret-lifecycle/insecure-debug",
            severity: Severity::Warn,
            message: format!("Type {name} derives Debug; secret-like types should not be logged"),
            attack: "Accidental logging or serialization of secret material can leak keys in \
                     logs, crash reports, or telemetry.",
            help: "Remove Debug, implement a redacted Debug manually, or use zeroize/secrecy \
                   patterns.",
            references: &["CWE-532", "CWE-319"],
            location,
            snippet,
            fingerprint,
        });
    }
}

impl<'ast> Visit<'ast> for InsecureDebugVisitor<'_, 'ast> {
    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        self.item_path.push(format!("struct {}", node.ident));
        self.check_item(node.span(), &node.ident.to_string(), &node.attrs);
        syn::visit::visit_item_struct(self, node);
        self.item_path.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        self.item_path.push(format!("enum {}", node.ident));
        self.check_item(node.span(), &node.ident.to_string(), &node.attrs);
        syn::visit::visit_item_enum(self, node);
        self.item_path.pop();
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        self.item_path.push(format!("union {}", node.ident));
        self.check_item(node.span(), &node.ident.to_string(), &node.attrs);
        syn::visit::visit_item_union(self, node);
        self.item_path.pop();
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }
}
