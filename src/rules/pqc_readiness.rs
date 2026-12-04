use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::rules::path_scan::top_level_local_names;
use crate::span::{location_and_snippet, span_text};

pub static CLASSICAL_ALGORITHM: ClassicalAlgorithm = ClassicalAlgorithm;

pub struct ClassicalAlgorithm;

const CLASSICAL_NAMES: &[&str] = &[
    "Ecdsa",
    "Ecdh",
    "Ed25519",
    "X25519",
    "NistP256",
    "NistP384",
    "NistP521",
    "Secp256k1",
    "P256",
    "P384",
    "P521",
    "K256",
    "Bls12_381",
    "bls12_381",
    "Bls12381",
    "bls12381",
    "Bn254",
    "bn254",
    "Bn128",
    "bn128",
    "Kzg",
    "kzg",
    "Groth16",
    "groth16",
    "Pairing",
    "pairing",
    "Dh",
    "DiffieHellman",
];

impl Rule for ClassicalAlgorithm {
    fn id(&self) -> &'static str {
        "pqc/classical-algorithm"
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
        let mut visitor = ClassicalAlgorithmVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct ClassicalAlgorithmVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    local_names: HashSet<String>,
}

impl ClassicalAlgorithmVisitor<'_, '_> {
    fn classical_name_in_path(&self, path: &syn::Path) -> Option<&'static str> {
        for segment in &path.segments {
            let name = segment.ident.to_string();
            if self.local_names.contains(&name) {
                continue;
            }

            if let Some(classical) = CLASSICAL_NAMES.iter().find(|&&c| c == name) {
                return Some(classical);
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
            "pqc/classical-algorithm",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "pqc/classical-algorithm".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::High,
            message: format!(
                "Classical (pre-quantum) algorithm {name} may need a PQC migration plan"
            ),
            attack:
                "Quantum computers threaten RSA, ECDSA, EdDSA, and finite-field/elliptic-curve \
                     DH. NIST recommends migrating to PQC algorithms (ML-KEM, ML-DSA, SLH-DSA) \
                     for long-term data."
                    .to_string(),
            help: "Audit usage and plan migration to ML-KEM for key establishment and \
                   ML-DSA/SLH-DSA for signatures where the quantum threat matters."
                .to_string(),
            references: vec![
                "NIST PQC standardization".to_string(),
                "CWE-1240".to_string(),
            ],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for ClassicalAlgorithmVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(name) = self.classical_name_in_path(node) {
            self.emit(node.span(), name);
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
