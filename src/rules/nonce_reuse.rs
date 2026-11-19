use std::collections::HashMap;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::location_and_snippet;

pub static NONCE_REUSE: NonceReuse = NonceReuse;

const RULE_ID: &str = "rng-misuse/nonce-reuse";

pub struct NonceReuse;

impl Rule for NonceReuse {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = NonceReuseVisitor { context, findings };
        visitor.visit_file(context.ast);
    }
}

struct NonceReuseVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
}

impl<'ast> Visit<'ast> for NonceReuseVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let mut collector = NonceCollector {
            nonces: HashMap::new(),
        };
        collector.visit_item_fn(node);

        for (name, spans) in collector.nonces {
            if spans.len() > 1 {
                if let Some(span) = spans.first() {
                    self.emit(&name, *span, spans.len());
                }
            }
        }

        syn::visit::visit_item_fn(self, node);
    }
}

impl NonceReuseVisitor<'_, '_> {
    fn emit(&mut self, name: &str, span: Span, call_count: usize) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };
        let normalized = normalize_snippet(&snippet);
        let finding = Finding {
            rule_id: RULE_ID.to_string(),
            short_id: crate::rules::short_id_for(RULE_ID)
                .unwrap_or(RULE_ID)
                .to_string(),
            severity: Severity::Warn,
            confidence: Confidence::Low,
            message: format!(
                "nonce/IV variable `{name}` may be reused across {call_count} encryption calls"
            ),
            attack: "Reusing a nonce with a stream cipher or AEAD destroys confidentiality and can leak the plaintext or key material.".to_string(),
            help: "Generate a fresh nonce for every encryption operation, or use a construction such as AES-GCM-SIV that tolerates nonce reuse.".to_string(),
            references: vec![
                "CWE-323".to_string(),
                "NIST SP 800-38A".to_string(),
            ],
            cwe: Some("CWE-323".to_string()),
            location,
            snippet,
            fingerprint: fingerprint(
                RULE_ID,
                self.context.package,
                self.context.path,
                name,
                &normalized,
                0,
            ),
            ..Default::default()
        };
        self.findings.push(finding);
    }
}

struct NonceCollector {
    nonces: HashMap<String, Vec<Span>>,
}

impl<'ast> Visit<'ast> for NonceCollector {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if expr_call_name(&node.func).is_some_and(|name| is_encrypt_name(&name)) {
            self.record_nonce_arg(node.args.iter(), node.span());
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if is_encrypt_name(&node.method.to_string()) {
            self.record_nonce_arg(node.args.iter(), node.span());
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

impl NonceCollector {
    fn record_nonce_arg<'a>(&mut self, args: impl Iterator<Item = &'a syn::Expr>, span: Span) {
        for arg in args {
            if let Some(ident) = nonce_variable_name(arg) {
                self.nonces.entry(ident).or_default().push(span);
            }
        }
    }
}

fn nonce_variable_name(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(path) => path
            .path
            .get_ident()
            .map(|ident| ident.to_string())
            .filter(|name| is_nonce_name(name)),
        syn::Expr::Reference(reference) => nonce_variable_name(&reference.expr),
        syn::Expr::Cast(cast) => nonce_variable_name(&cast.expr),
        syn::Expr::Paren(paren) => nonce_variable_name(&paren.expr),
        _ => None,
    }
}

fn expr_call_name(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(path) => path.path.segments.last().map(|s| s.ident.to_string()),
        syn::Expr::Group(group) => expr_call_name(&group.expr),
        syn::Expr::Paren(paren) => expr_call_name(&paren.expr),
        _ => None,
    }
}

fn is_encrypt_name(name: &str) -> bool {
    matches!(
        name,
        "encrypt" | "encrypt_in_place" | "encrypt_next_in_place"
    )
}

fn is_nonce_name(name: &str) -> bool {
    name == "nonce"
        || name == "iv"
        || name == "initialization_vector"
        || name.ends_with("_nonce")
        || name.ends_with("_iv")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(source: &str) -> HashMap<String, Vec<Span>> {
        let file = syn::parse_file(source).unwrap();
        let mut collector = NonceCollector {
            nonces: HashMap::new(),
        };
        collector.visit_file(&file);
        collector.nonces
    }

    #[test]
    fn only_encryption_calls_record_nonces() {
        let nonces = collect(
            r#"
fn f() {
    let nonce = [1u8; 12];
    helper(&nonce);
    helper(&nonce);
}
"#,
        );
        assert!(nonces.is_empty());
    }

    #[test]
    fn free_and_method_encryption_calls_record_nonces() {
        let free = collect(
            r#"
fn f() {
    let nonce = [1u8; 12];
    encrypt(&nonce);
    encrypt(&nonce);
}
"#,
        );
        assert_eq!(free.get("nonce").map(Vec::len), Some(2));

        let method = collect(
            r#"
fn f() {
    let nonce = [1u8; 12];
    aead.encrypt(&nonce);
    aead.encrypt(&nonce);
}
"#,
        );
        assert_eq!(method.get("nonce").map(Vec::len), Some(2));
    }

    #[test]
    fn encryption_call_names_are_recognized() {
        assert!(is_encrypt_name("encrypt"));
        assert!(is_encrypt_name("encrypt_in_place"));
        assert!(is_encrypt_name("encrypt_next_in_place"));
        assert!(!is_encrypt_name("decrypt"));
        assert!(!is_encrypt_name("encrypt_user"));
    }
}
