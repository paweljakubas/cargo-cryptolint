use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Expr, ExprAssign, ExprLit, ExprMethodCall, ItemFn, Lit, Local, Pat};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::rules::NodeInterest;
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static PREDICTABLE_NONCE: PredictableNonce = PredictableNonce;

pub struct PredictableNonce;

impl Rule for PredictableNonce {
    fn id(&self) -> &'static str {
        "rng-misuse/predictable-nonce"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::Local,
            NodeInterest::ExprAssign,
            NodeInterest::ExprMethodCall,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = PredictableNonceVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
        };

        visitor.visit_file(context.ast);
    }
}

struct PredictableNonceVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
}

impl PredictableNonceVisitor<'_, '_> {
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
            "rng-misuse/predictable-nonce",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "rng-misuse/predictable-nonce".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::Medium,
            message: "Predictable nonce/IV (all-zero or constant) detected".to_string(),
            attack: "Reusing or using predictable nonces/IVs breaks confidentiality and \
                     authentication for stream ciphers, AEADs, and MACs (for example AES-GCM \
                     nonce reuse leads to plaintext recovery)."
                .to_string(),
            help: "Generate nonces with a CSPRNG or use a sequential counter with a unique \
                   per-key/base value; never use all-zero nonces."
                .to_string(),
            references: vec!["CWE-323".to_string(), "CWE-329".to_string()],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn is_nonce_name(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        lower.contains("nonce") || lower.contains("iv")
    }

    fn is_all_zero(expr: &Expr) -> bool {
        match expr {
            Expr::Array(array) => array.elems.iter().all(is_zero_literal),
            Expr::Repeat(repeat) => is_zero_literal(&repeat.expr),
            Expr::Reference(reference) => Self::is_all_zero(&reference.expr),
            Expr::Group(group) => Self::is_all_zero(&group.expr),
            _ => false,
        }
    }
}

impl<'ast> Visit<'ast> for PredictableNonceVisitor<'_, 'ast> {
    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init {
            if Self::is_all_zero(&init.expr) {
                if let Pat::Ident(ident) = &node.pat {
                    if self.is_nonce_name(&ident.ident.to_string()) {
                        self.emit(node.span());
                    }
                }
            }
        }

        syn::visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if Self::is_all_zero(&node.right) {
            if let Expr::Path(path) = &*node.left {
                if let Some(first) = path.path.segments.first() {
                    if self.is_nonce_name(&first.ident.to_string()) {
                        self.emit(node.span());
                    }
                }
            }
        }

        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();

        let receiver_is_nonce = if let Expr::Path(path) = &*node.receiver {
            path.path
                .segments
                .first()
                .is_some_and(|s| self.is_nonce_name(&s.ident.to_string()))
        } else {
            false
        };

        if receiver_is_nonce {
            if method == "fill" {
                if let Some(first) = node.args.first() {
                    if is_zero_literal(first) {
                        self.emit(node.span());
                    }
                }
            }

            if method == "copy_from_slice" {
                if let Some(first) = node.args.first() {
                    if Self::is_all_zero(first) {
                        self.emit(node.span());
                    }
                }
            }
        }

        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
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

fn is_zero_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(int), ..
        }) => int.base10_parse::<i64>().ok() == Some(0),
        Expr::Group(group) => is_zero_literal(&group.expr),
        _ => false,
    }
}
