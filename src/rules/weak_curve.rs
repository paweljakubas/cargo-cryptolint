use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::rules::NodeInterest;
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::rules::path_scan::top_level_local_names;
use crate::span::{location_and_snippet, span_text};

pub static UNSAFE_CURVE: UnsafeCurve = UnsafeCurve;

pub struct UnsafeCurve;

const WEAK_CURVES: &[&str] = &[
    "SECP112R1",
    "SECP128R1",
    "SECP160K1",
    "SECP160R1",
    "SECP160R2",
    "SECP192K1",
    "SECP192R1",
    "SECP224K1",
    "SECP224R1",
    "SECT113R1",
    "SECT113R2",
    "SECT131R1",
    "SECT131R2",
    "SECT163R1",
    "SECT163R2",
    "SECT193R1",
    "SECT193R2",
    "SECT233R1",
    "SECT233R2",
    "BRAINPOOLP160R1",
    "BRAINPOOLP192R1",
    "BRAINPOOLP224R1",
    "NistP192",
    "NistP224",
    "Secp192k1",
    "Secp224k1",
    "Secp160k1",
    "Secp160r1",
    "Secp160r2",
    "Secp112r1",
    "Secp128r1",
    "BrainpoolP160r1",
    "BrainpoolP192r1",
    "BrainpoolP224r1",
];

impl Rule for UnsafeCurve {
    fn id(&self) -> &'static str {
        "weak-curve/unsafe-curve"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = WeakCurveVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct WeakCurveVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    local_names: HashSet<String>,
}

impl WeakCurveVisitor<'_, '_> {
    fn weak_curve_in_path(&self, path: &syn::Path) -> Option<&'static str> {
        for segment in &path.segments {
            let name = segment.ident.to_string();
            if self.local_names.contains(&name) {
                continue;
            }

            if let Some(weak) = WEAK_CURVES.iter().find(|&&weak| weak == name) {
                return Some(weak);
            }
        }

        None
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, curve: &'static str) {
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
            "weak-curve/unsafe-curve",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "weak-curve/unsafe-curve".to_string(),
            severity: Severity::Deny,
            confidence: Confidence::High,
            message: format!("Elliptic curve {curve} is considered weak or deprecated"),
            attack: "Small-order curves are vulnerable to Pollard rho and MOV attacks; NIST and \
                     BSI deprecate or disallow curves below ~256 bits for most use cases."
                .to_string(),
            help: "Use NIST P-256/P-384/P-521, Curve25519, or secp256k1 only if explicitly \
                   required."
                .to_string(),
            references: vec![
                "NIST SP 800-131A Rev. 2".to_string(),
                "RFC 8422".to_string(),
                "CWE-327".to_string(),
            ],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for WeakCurveVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(curve) = self.weak_curve_in_path(node) {
            self.emit(node.span(), curve);
        }

        syn::visit::visit_path(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.item_path.push("impl".to_string());
        syn::visit::visit_item_impl(self, node);
        self.item_path.pop();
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

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.item_path.push(format!("trait {}", node.ident));
        syn::visit::visit_item_trait(self, node);
        self.item_path.pop();
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        self.item_path.push(format!("type {}", node.ident));
        syn::visit::visit_item_type(self, node);
        self.item_path.pop();
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        self.item_path.push(format!("union {}", node.ident));
        syn::visit::visit_item_union(self, node);
        self.item_path.pop();
    }
}
