use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::inventory::match_primitive;
use crate::recommendations::Approval;
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

pub static PRIMITIVE: CatalogPrimitiveRule = CatalogPrimitiveRule;

pub struct CatalogPrimitiveRule;

/// Primitives already covered by dedicated rules. The catalog rule focuses on
/// authority-specific guidance (e.g. CNSA 2.0 treating SHA-256 as transitional)
/// without duplicating findings from the existing weak-hash/cipher/rng rules.
const DEDICATED_RULE_PRIMITIVES: &[&str] = &["MD5", "SHA-1", "DES", "RC4", "ThreadRng"];

impl Rule for CatalogPrimitiveRule {
    fn id(&self) -> &str {
        "crypto-catalog/primitive"
    }

    fn default_severity(&self) -> Severity {
        // The actual severity is derived from the catalog entry at runtime.
        Severity::Info
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        // The catalog source itself intentionally names every primitive, including
        // transitional/forbidden ones; scanning it would produce self-referential noise.
        if context
            .path
            .to_string_lossy()
            .ends_with("src/recommendations.rs")
        {
            return;
        }
        let mut visitor = CatalogVisitor { context, findings };
        visitor.visit_file(context.ast);
    }
}

struct CatalogVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
}

impl CatalogVisitor<'_, '_> {
    fn emit(&mut self, path: &syn::Path, family: crate::inventory::PrimitiveFamily, name: &str) {
        let recommendation = self.context.catalog.recommend(family, name);
        if recommendation.approval == Approval::Approved {
            return;
        }
        if DEDICATED_RULE_PRIMITIVES.contains(&name) {
            return;
        }

        let Some((location, snippet)) =
            location_and_snippet(self.context.source, path.span(), self.context.path)
        else {
            return;
        };

        let severity = match recommendation.approval {
            Approval::Forbidden => Severity::Deny,
            Approval::Legacy => Severity::Warn,
            Approval::Transitional => Severity::Info,
            Approval::Approved => return,
        };

        let authority = &self.context.catalog.authority;
        let message = format!(
            "{} is {} under {}",
            name, recommendation.approval, authority
        );
        let help = match &recommendation.replacement {
            Some(replacement) => format!("Use {} instead. {}", replacement, recommendation.note),
            None => recommendation.note.clone(),
        };

        let normalized = normalize_snippet(span_text(self.context.source, path.span()));
        let fingerprint = fingerprint(
            "crypto-catalog/primitive",
            self.context.package,
            self.context.path,
            "<catalog>",
            &normalized,
            1,
        );

        self.findings.push(Finding {
            rule_id: "crypto-catalog/primitive".to_string(),
            severity,
            confidence: Confidence::High,
            message,
            attack: format!(
                "Using a primitive that is {} under {} may violate compliance or introduce cryptographic weakness.",
                recommendation.approval, authority
            ),
            help,
            references: Vec::new(),
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for CatalogVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some((family, name)) = match_primitive(node) {
            self.emit(node, family, name);
        }
        syn::visit::visit_path(self, node);
    }
}
