use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, ItemEnum, ItemStruct, ItemUnion};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static INSECURE_DEBUG: InsecureDebug = InsecureDebug;
pub static INSECURE_CLONE: InsecureClone = InsecureClone;
pub static INSECURE_DISPLAY: InsecureDisplay = InsecureDisplay;
pub static INSECURE_COPY: InsecureCopy = InsecureCopy;
pub static INSECURE_SERIALIZE: InsecureSerialize = InsecureSerialize;
pub static MISSING_ZEROIZE: MissingZeroize = MissingZeroize;

pub struct InsecureDebug;
pub struct InsecureClone;
pub struct InsecureDisplay;
pub struct InsecureCopy;
pub struct InsecureSerialize;
pub struct MissingZeroize;

impl Rule for InsecureDebug {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-debug"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Debug);
        visitor.visit_file(context.ast);
    }
}

impl Rule for InsecureClone {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-clone"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Clone);
        visitor.visit_file(context.ast);
    }
}

impl Rule for InsecureDisplay {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-display"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Display);
        visitor.visit_file(context.ast);
    }
}

impl Rule for InsecureCopy {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-copy"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Copy);
        visitor.visit_file(context.ast);
    }
}

impl Rule for InsecureSerialize {
    fn id(&self) -> &'static str {
        "secret-lifecycle/insecure-serialize"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Serialize);
        visitor.visit_file(context.ast);
    }
}

impl Rule for MissingZeroize {
    fn id(&self) -> &'static str {
        "secret-lifecycle/missing-zeroize"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::ItemStruct,
            NodeInterest::ItemEnum,
            NodeInterest::ItemUnion,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = LifecycleVisitor::new(context, findings, Check::Zeroize);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    Debug,
    Clone,
    Display,
    Copy,
    Serialize,
    Zeroize,
}

impl Check {
    fn trait_name(self) -> &'static str {
        match self {
            Check::Debug => "Debug",
            Check::Clone => "Clone",
            Check::Display => "Display",
            Check::Copy => "Copy",
            Check::Serialize => "Serialize",
            Check::Zeroize => "Zeroize",
        }
    }

    fn rule_id(self) -> &'static str {
        match self {
            Check::Debug => "secret-lifecycle/insecure-debug",
            Check::Clone => "secret-lifecycle/insecure-clone",
            Check::Display => "secret-lifecycle/insecure-display",
            Check::Copy => "secret-lifecycle/insecure-copy",
            Check::Serialize => "secret-lifecycle/insecure-serialize",
            Check::Zeroize => "secret-lifecycle/missing-zeroize",
        }
    }

    fn message(self, name: &str) -> String {
        match self {
            Check::Debug => {
                format!("Type {name} derives Debug; secret-like types should not be logged")
            }
            Check::Clone => format!(
                "Type {name} derives Clone; secret-like types should avoid implicit duplication"
            ),
            Check::Display => {
                format!("Type {name} derives Display; secret-like types should not be printable")
            }
            Check::Copy => format!(
                "Type {name} derives Copy; secret-like types should not be implicitly bit-copied"
            ),
            Check::Serialize => {
                format!("Type {name} derives Serialize; secret-like types should not be serialized")
            }
            Check::Zeroize => format!(
                "Type {name} does not derive Zeroize or ZeroizeOnDrop; secret material may linger in memory"
            ),
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::Debug | Check::Display => {
                "Accidental logging or serialization of secret material can leak keys in logs, \
                 crash reports, or telemetry."
            }
            Check::Clone | Check::Copy => {
                "Implicit duplication makes it easy to spread secret material across the program, \
                 increasing the surface area for leaks."
            }
            Check::Serialize => {
                "Serializing secret material can write keys to JSON, config files, logs, or \
                 network streams."
            }
            Check::Zeroize => {
                "Without explicit zeroization, secret keys and seeds may remain in memory after \
                 drop, readable by memory-dump or side-channel attacks."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::Debug => "Remove Debug or implement a redacted Debug manually.",
            Check::Clone => "Avoid deriving Clone; use explicit, audited duplication if needed.",
            Check::Display => "Do not implement Display for secret types; return a redacted label.",
            Check::Copy => "Avoid deriving Copy; use explicit move semantics for secret types.",
            Check::Serialize => {
                "Do not derive Serialize for secret types; serialize a redacted handle instead."
            }
            Check::Zeroize => "Derive Zeroize or ZeroizeOnDrop, or call zeroize() in Drop.",
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::Debug => &["CWE-532", "CWE-319"],
            Check::Clone | Check::Copy => &["CWE-319"],
            Check::Display => &["CWE-532", "CWE-319"],
            Check::Serialize => &["CWE-532", "CWE-319", "CWE-312"],
            Check::Zeroize => &["CWE-316"],
        }
    }

    fn confidence(self) -> Confidence {
        Confidence::Medium
    }
}

struct LifecycleVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    check: Check,
}

impl<'a, 'ast> LifecycleVisitor<'a, 'ast> {
    fn new(context: &'a FileContext<'ast>, findings: &'a mut Vec<Finding>, check: Check) -> Self {
        Self {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            check,
        }
    }

    fn check_item(&mut self, span: Span, name: &str, attrs: &[Attribute]) {
        if !is_secret_like(name) {
            return;
        }

        // Rule singleton structs in memory_hygiene.rs intentionally have secret-like
        // names but do not store secret material.
        if matches!(self.check, Check::Zeroize)
            && self
                .context
                .path
                .to_string_lossy()
                .ends_with("src/rules/memory_hygiene.rs")
        {
            return;
        }

        let should_flag = match self.check {
            Check::Zeroize => !derives(attrs, "Zeroize") && !derives(attrs, "ZeroizeOnDrop"),
            _ => derives(attrs, self.check.trait_name()),
        };

        if !should_flag {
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
            self.check.rule_id(),
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: self.check.rule_id().to_string(),
            severity: Severity::Warn,
            confidence: self.check.confidence(),
            message: self.check.message(name),
            attack: self.check.attack().to_string(),
            help: self.check.help().to_string(),
            references: self
                .check
                .references()
                .iter()
                .map(|&r| r.to_string())
                .collect(),
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for LifecycleVisitor<'_, 'ast> {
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

fn is_secret_like(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("secret")
        || lower.contains("privatekey")
        || lower.contains("privkey")
        || lower.contains("password")
        || lower.contains("seed")
        || lower.contains("mnemonic")
}

fn derives(attrs: &[Attribute], trait_name: &str) -> bool {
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
            .any(|part| part.trim() == trait_name)
        {
            return true;
        }
    }

    false
}
