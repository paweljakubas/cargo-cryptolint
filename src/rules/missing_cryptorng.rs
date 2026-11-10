use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{GenericParam, ImplItemFn, ItemFn, Signature, Type, TypeParamBound, WherePredicate};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static MISSING_CRYPTORNG_BOUND: MissingCryptoRngBound = MissingCryptoRngBound;

pub struct MissingCryptoRngBound;

impl Rule for MissingCryptoRngBound {
    fn id(&self) -> &'static str {
        "rng-misuse/missing-cryptorng-bound"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Signature])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MissingCryptoRngVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
        };

        visitor.visit_file(context.ast);
    }
}

struct MissingCryptoRngVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
}

impl MissingCryptoRngVisitor<'_, '_> {
    fn check_signature(&mut self, sig: &Signature) {
        if !is_likely_crypto_function(sig) {
            return;
        }

        for param in &sig.generics.params {
            let GenericParam::Type(type_param) = param else {
                continue;
            };

            let mut has_rng = false;
            let mut has_crypto_rng = false;

            for bound in &type_param.bounds {
                self.classify_bound(bound, &mut has_rng, &mut has_crypto_rng);
            }

            if let Some(where_clause) = &sig.generics.where_clause {
                for predicate in &where_clause.predicates {
                    let WherePredicate::Type(pred) = predicate else {
                        continue;
                    };
                    let Type::Path(type_path) = &pred.bounded_ty else {
                        continue;
                    };
                    if !type_path.path.is_ident(&type_param.ident) {
                        continue;
                    }
                    for bound in &pred.bounds {
                        self.classify_bound(bound, &mut has_rng, &mut has_crypto_rng);
                    }
                }
            }

            if has_rng && !has_crypto_rng {
                self.emit(sig.span());
                return;
            }
        }
    }

    fn classify_bound(
        &self,
        bound: &TypeParamBound,
        has_rng: &mut bool,
        has_crypto_rng: &mut bool,
    ) {
        let TypeParamBound::Trait(trait_bound) = bound else {
            return;
        };

        if let Some(last) = trait_bound.path.segments.last() {
            let name = last.ident.to_string();
            if name == "Rng" || name == "RngCore" {
                *has_rng = true;
            }
            if name == "CryptoRng" {
                *has_crypto_rng = true;
            }
        }
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span) {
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
            "rng-misuse/missing-cryptorng-bound",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "rng-misuse/missing-cryptorng-bound".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::High,
            message: "RNG parameter lacks a CryptoRng bound".to_string(),
            attack: "A generic RNG bounded only by Rng or RngCore can be satisfied by a \
                     non-cryptographic RNG, leading to weak keys or nonces if callers pass a \
                     predictable generator."
                .to_string(),
            help: "Add CryptoRng to the bound, for example R: Rng + CryptoRng or \
                   R: RngCore + CryptoRng."
                .to_string(),
            references: vec!["Rust rand book: CSPRNGs".to_string(), "CWE-338".to_string()],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for MissingCryptoRngVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.item_path.push(format!("fn {}", node.sig.ident));
        self.check_signature(&node.sig);
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.item_path.push(format!("fn {}", node.sig.ident));
        self.check_signature(&node.sig);
        syn::visit::visit_impl_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }
}

fn is_likely_crypto_function(sig: &Signature) -> bool {
    let name = sig.ident.to_string().to_lowercase();
    let crypto_keywords = [
        "key",
        "nonce",
        "secret",
        "encrypt",
        "decrypt",
        "sign",
        "verify",
        "mac",
        "derive",
        "seed",
        "random",
        "generate",
        "gen",
        "auth",
        "commit",
        "challenge",
    ];

    if crypto_keywords.iter().any(|kw| name.contains(kw)) {
        return true;
    }

    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input {
            if let syn::Pat::Ident(ident) = &*pat_type.pat {
                let param = ident.ident.to_string().to_lowercase();
                if param.contains("key") || param.contains("nonce") || param.contains("secret") {
                    return true;
                }
            }
        }
    }

    false
}
