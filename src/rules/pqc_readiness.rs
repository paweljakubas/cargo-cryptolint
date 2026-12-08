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
pub static BROKEN_PQC_ALGORITHM: BrokenPqcAlgorithm = BrokenPqcAlgorithm;
pub static STATEFUL_HASH_SIGNATURE: StatefulHashSignature = StatefulHashSignature;

pub struct ClassicalAlgorithm;
pub struct BrokenPqcAlgorithm;
pub struct StatefulHashSignature;

const CLASSICAL_NAMES: &[&str] = &[
    "Ecdsa",
    "Ecdh",
    "EdDsa",
    "Ed25519",
    "Ed448",
    "X25519",
    "X448",
    "NistP256",
    "NistP384",
    "NistP521",
    "Secp256k1",
    "P256",
    "P384",
    "P521",
    "K256",
    "Rsa",
    "Dsa",
    "ElGamal",
    "Pkcs1v15",
    "Oaep",
    "Pss",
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

const BROKEN_PQC_NAMES: &[(&str, &str, &str)] = &[
    (
        "Sike",
        "SIKE",
        "SIKE/SIDH is broken by a classical attack (2022)",
    ),
    (
        "Sidh",
        "SIKE",
        "SIKE/SIDH is broken by a classical attack (2022)",
    ),
    (
        "Rainbow",
        "Rainbow",
        "Rainbow was broken by classical attacks",
    ),
    (
        "Gemss",
        "GeMSS",
        "GeMSS was broken by improved classical attacks",
    ),
];

const STATEFUL_HASH_NAMES: &[&str] = &["Xmss", "Lms", "Hss"];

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
        let mut visitor = PqcNameVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            local_names: top_level_local_names(context.ast),
            mode: PqcMode::Classical,
        };

        visitor.visit_file(context.ast);
    }
}

impl Rule for BrokenPqcAlgorithm {
    fn id(&self) -> &'static str {
        "pqc/broken-algorithm"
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
        let mut visitor = PqcNameVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            local_names: top_level_local_names(context.ast),
            mode: PqcMode::Broken,
        };

        visitor.visit_file(context.ast);
    }
}

impl Rule for StatefulHashSignature {
    fn id(&self) -> &'static str {
        "pqc/stateful-hash-signature"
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
        let mut visitor = PqcNameVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            local_names: top_level_local_names(context.ast),
            mode: PqcMode::Stateful,
        };

        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum PqcMode {
    Classical,
    Broken,
    Stateful,
}

struct PqcNameVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    local_names: HashSet<String>,
    mode: PqcMode,
}

impl PqcNameVisitor<'_, '_> {
    fn matched_name(&self, path: &syn::Path) -> Option<(&'static str, Option<&'static str>)> {
        let mut best: Option<(&str, Option<&str>)> = None;
        for segment in &path.segments {
            let name = segment.ident.to_string();
            if self.local_names.contains(&name) {
                continue;
            }
            match self.mode {
                PqcMode::Classical => {
                    for &classical in CLASSICAL_NAMES {
                        if classical_matches(&name, classical)
                            && best.is_none_or(|(current, _)| classical.len() > current.len())
                        {
                            best = Some((classical, None));
                        }
                    }
                }
                PqcMode::Broken => {
                    for &(marker, display, note) in BROKEN_PQC_NAMES {
                        if name.eq_ignore_ascii_case(marker)
                            && best.is_none_or(|(current, _)| display.len() > current.len())
                        {
                            best = Some((display, Some(note)));
                        }
                    }
                }
                PqcMode::Stateful => {
                    for &marker in STATEFUL_HASH_NAMES {
                        if name.eq_ignore_ascii_case(marker)
                            && best.is_none_or(|(current, _)| marker.len() > current.len())
                        {
                            best = Some((marker, None));
                        }
                    }
                }
            }
        }
        best
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, name: &str, detail: Option<&str>) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let mut normalized = normalize_snippet(span_text(self.context.source, span));
        if normalized.is_empty() {
            normalized = normalize_snippet(&snippet);
        }

        let rule_id = match self.mode {
            PqcMode::Classical => "pqc/classical-algorithm",
            PqcMode::Broken => "pqc/broken-algorithm",
            PqcMode::Stateful => "pqc/stateful-hash-signature",
        };
        let item_path = self.current_item_path();
        let occurrence = {
            let key = (item_path.clone(), normalized.clone());
            let value = self.occurrences.entry(key).or_insert(0);
            *value += 1;
            *value
        };

        let fingerprint = fingerprint(
            rule_id,
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        let (severity, message, attack, help, references) = match self.mode {
            PqcMode::Classical => (
                Severity::Warn,
                format!("Classical (pre-quantum) algorithm {name} may need a PQC migration plan"),
                "Quantum computers threaten RSA, ECDSA/EdDSA, finite-field/elliptic-curve DH, and pairing-based assumptions. NIST recommends PQC migration for long-lived confidentiality or signatures.".to_string(),
                "Audit usage and plan migration to ML-KEM for key establishment and ML-DSA/SLH-DSA for signatures where the quantum threat matters. Treat RSA padding names (PKCS1v15/OAEP/PSS) as RSA-dependent.".to_string(),
                vec!["NIST PQC standardization".to_string(), "CWE-1240".to_string()],
            ),
            PqcMode::Broken => (
                Severity::Deny,
                format!("Broken or discarded post-quantum algorithm {name} must not be used"),
                detail.unwrap_or("This PQC candidate was broken or discarded after cryptanalysis.").to_string(),
                "Use NIST-standardized PQC: ML-KEM for KEM, ML-DSA or SLH-DSA for signatures. Do not deploy broken PQC candidates.".to_string(),
                vec!["NIST PQC standardization".to_string(), "CWE-327".to_string()],
            ),
            PqcMode::Stateful => (
                Severity::Warn,
                format!("Stateful hash-based signature {name} requires strict one-time state management"),
                "LMS/XMSS private key states must never be reused. Reusing a one-time state can reveal signing key material and forge signatures.".to_string(),
                "Use LMS/XMSS/HSS only with persistent monotonic state, concurrency control, and backup/restore protection. Prefer stateless ML-DSA/SLH-DSA unless stateful signing is required.".to_string(),
                vec!["NIST SP 800-208".to_string(), "CWE-1240".to_string()],
            ),
        };

        self.findings.push(Finding {
            rule_id: rule_id.to_string(),
            severity,
            confidence: Confidence::High,
            message,
            attack,
            help,
            references,
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

const PREFIX_MATCHED_NAMES: &[&str] = &[
    "Ecdsa",
    "Ecdh",
    "EdDsa",
    "Ed25519",
    "Ed448",
    "X25519",
    "X448",
    "NistP256",
    "NistP384",
    "NistP521",
    "Secp256k1",
    "P256",
    "P384",
    "P521",
    "K256",
    "Rsa",
    "Dsa",
    "ElGamal",
    "Pkcs1v15",
    "Oaep",
    "Pss",
];

fn classical_matches(name: &str, marker: &str) -> bool {
    if name.eq_ignore_ascii_case(marker) {
        return true;
    }

    marker.len() >= 3
        && PREFIX_MATCHED_NAMES.contains(&marker)
        && name.to_lowercase().starts_with(&marker.to_lowercase())
}

impl<'ast> Visit<'ast> for PqcNameVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some((name, detail)) = self.matched_name(node) {
            self.emit(node.span(), name, detail);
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
