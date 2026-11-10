use std::collections::HashMap;

use proc_macro2::Span;
use syn::Path;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Fix, Severity};
use crate::rules::NodeInterest;
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static WEAK_TLS_PROTOCOL: WeakTlsProtocol = WeakTlsProtocol;

pub struct WeakTlsProtocol;

impl Rule for WeakTlsProtocol {
    fn id(&self) -> &'static str {
        "insecure-tls/weak-protocol"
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
        let weak_protocols = context
            .config
            .rule_param::<Vec<String>>("insecure-tls/weak-protocol", "weak_protocols")
            .unwrap_or_else(default_weak_protocols);

        let mut visitor = TlsVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            weak_protocols,
        };
        visitor.visit_file(context.ast);
    }
}

fn default_weak_protocols() -> Vec<String> {
    vec![
        "Sslv2".to_string(),
        "Sslv3".to_string(),
        "Tlsv1_0".to_string(),
        "Tlsv1_1".to_string(),
        "Tlsv10".to_string(),
        "Tlsv11".to_string(),
        "TLSv1_0".to_string(),
        "TLSv1_1".to_string(),
        "TLSv1".to_string(),
        "tlsv1".to_string(),
        "tlsv1_1".to_string(),
        "sslv23".to_string(),
        "Sslv23".to_string(),
        "SSLv23".to_string(),
    ]
}

struct TlsVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    weak_protocols: Vec<String>,
}

impl TlsVisitor<'_, '_> {
    fn is_weak_tls_path(&self, path: &Path) -> Option<String> {
        let last = path.segments.last()?;
        let name = last.ident.to_string();
        self.weak_protocols
            .iter()
            .find(|weak| weak.as_str() == name)
            .cloned()
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, protocol: &str) {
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
            "insecure-tls/weak-protocol",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "insecure-tls/weak-protocol".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::High,
            message: format!("Weak TLS/SSL protocol {protocol} detected"),
            attack: "TLS 1.0, TLS 1.1, and SSLv3 are deprecated and vulnerable to attacks such as \
                     POODLE, BEAST, and downgrade attacks."
                .to_string(),
            help: "Use TLS 1.2 or TLS 1.3 only, and configure modern cipher suites.".to_string(),
            references: vec![
                "RFC-8996".to_string(),
                "BSI-TR-02102-2".to_string(),
                "CWE-326".to_string(),
            ],
            location: location.clone(),
            snippet,
            fingerprint,
            allowed: false,
            allow_reason: None,
            allow_ticket: None,
            allow_expires: None,
            fixes: vec![Fix {
                description: "Upgrade to TLS 1.2 or TLS 1.3".to_string(),
                location,
                replacement: "/* use TLS 1.2+ */".to_string(),
            }],
            ..Finding::default()
        });
    }
}

impl<'ast> Visit<'ast> for TlsVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast Path) {
        if let Some(protocol) = self.is_weak_tls_path(node) {
            self.emit(node.span(), &protocol);
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }
}
