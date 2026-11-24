use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

pub static UNSIGNED_FIELD_LOAD: UnsignedFieldLoad = UnsignedFieldLoad;
pub static UNMEASURED_BOOT: UnmeasuredBoot = UnmeasuredBoot;
pub static MISSING_KEY_ESCROW: MissingKeyEscrow = MissingKeyEscrow;

pub struct UnsignedFieldLoad;
pub struct UnmeasuredBoot;
pub struct MissingKeyEscrow;

impl Rule for UnsignedFieldLoad {
    fn id(&self) -> &str {
        "mil-update/unsigned-field-load"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MilVisitor::new(context, findings, Check::UnsignedFieldLoad);
        visitor.visit_file(context.ast);
    }
}

impl Rule for UnmeasuredBoot {
    fn id(&self) -> &str {
        "mil-boot/unmeasured-boot"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MilVisitor::new(context, findings, Check::UnmeasuredBoot);
        visitor.visit_file(context.ast);
    }
}

impl Rule for MissingKeyEscrow {
    fn id(&self) -> &str {
        "mil-key/missing-key-escrow"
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
        let mut visitor = MilVisitor::new(context, findings, Check::MissingKeyEscrow);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    UnsignedFieldLoad,
    UnmeasuredBoot,
    MissingKeyEscrow,
}

impl Check {
    fn rule_id(self) -> &'static str {
        match self {
            Check::UnsignedFieldLoad => "mil-update/unsigned-field-load",
            Check::UnmeasuredBoot => "mil-boot/unmeasured-boot",
            Check::MissingKeyEscrow => "mil-key/missing-key-escrow",
        }
    }

    fn default_severity(self) -> Severity {
        match self {
            Check::UnsignedFieldLoad => Severity::Deny,
            Check::UnmeasuredBoot => Severity::Deny,
            Check::MissingKeyEscrow => Severity::Warn,
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            Check::UnsignedFieldLoad => Confidence::Medium,
            Check::UnmeasuredBoot => Confidence::High,
            Check::MissingKeyEscrow => Confidence::Low,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Check::UnsignedFieldLoad => {
                "Field-load or deployable update does not verify a cryptographic signature"
            }
            Check::UnmeasuredBoot => "Boot chain lacks attestation or measured-boot enforcement",
            Check::MissingKeyEscrow => {
                "Key generation function does not show evidence of escrow or backup"
            }
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::UnsignedFieldLoad => {
                "A tampered field load can compromise tactical systems in contested environments."
            }
            Check::UnmeasuredBoot => {
                "An attacker can boot an unauthorized operating system or hypervisor without detection."
            }
            Check::MissingKeyEscrow => {
                "Lost or destroyed keys can cause permanent data loss or mission failure."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::UnsignedFieldLoad => {
                "Verify an ECDSA, Ed25519, or RSA-PSS signature and checksum over every field load."
            }
            Check::UnmeasuredBoot => {
                "Enable TPM/TEE measured boot and compare measurements against a known-good policy."
            }
            Check::MissingKeyEscrow => {
                "Document key escrow, recovery, and backup procedures alongside generation code."
            }
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::UnsignedFieldLoad => &["NIST-SP-800-171", "DISA-STIG", "CWE-494"],
            Check::UnmeasuredBoot => &["NIST-SP-800-155", "DISA-STIG", "CWE-1326"],
            Check::MissingKeyEscrow => &["NIST-SP-800-57", "CMMC", "CWE-320"],
        }
    }
}

struct MilVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    check: Check,
}

impl<'a, 'ast> MilVisitor<'a, 'ast> {
    fn new(context: &'a FileContext<'ast>, findings: &'a mut Vec<Finding>, check: Check) -> Self {
        Self {
            context,
            findings,
            check,
        }
    }

    fn emit(&mut self, span: proc_macro2::Span) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let normalized = normalize_snippet(span_text(self.context.source, span));
        let fingerprint = fingerprint(
            self.check.rule_id(),
            self.context.package,
            self.context.path,
            "<military-crypto>",
            &normalized,
            1,
        );

        self.findings.push(Finding {
            rule_id: self.check.rule_id().to_string(),
            severity: self.check.default_severity(),
            confidence: self.check.confidence(),
            message: self.check.message().to_string(),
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

impl<'ast> Visit<'ast> for MilVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let name = node.sig.ident.to_string();

        if matches!(self.check, Check::UnsignedFieldLoad) && is_field_load_fn(&name) {
            let mut verifier = SignatureVerifier { found: false };
            verifier.visit_block(&node.block);
            if !verifier.found {
                self.emit(node.sig.ident.span());
            }
        }

        if matches!(self.check, Check::UnmeasuredBoot) && is_unmeasured_boot_fn(&name) {
            self.emit(node.sig.ident.span());
        }

        if matches!(self.check, Check::MissingKeyEscrow) && is_key_generation_fn(&name) {
            let mut escrow = EscrowChecker { found: false };
            escrow.visit_block(&node.block);
            if !escrow.found {
                self.emit(node.sig.ident.span());
            }
        }

        syn::visit::visit_item_fn(self, node);
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        if matches!(self.check, Check::UnmeasuredBoot) {
            if let Some(ident) = &node.ident {
                if is_unmeasured_boot_name(&ident.to_string()) {
                    self.emit(ident.span());
                }
            }
        }
        syn::visit::visit_field(self, node);
    }

    fn visit_fn_arg(&mut self, node: &'ast syn::FnArg) {
        if matches!(self.check, Check::UnmeasuredBoot) {
            if let syn::FnArg::Typed(pat_type) = node {
                if let syn::Pat::Ident(pat_ident) = &*pat_type.pat {
                    if is_unmeasured_boot_name(&pat_ident.ident.to_string()) {
                        self.emit(pat_ident.ident.span());
                    }
                }
            }
        }
        syn::visit::visit_fn_arg(self, node);
    }
}

struct SignatureVerifier {
    found: bool,
}

impl<'ast> Visit<'ast> for SignatureVerifier {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        let text = node
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if is_signature_verification_path(&text) {
            self.found = true;
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if is_signature_verification_method(&name) {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

struct EscrowChecker {
    found: bool,
}

impl<'ast> Visit<'ast> for EscrowChecker {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        let text = node
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if is_escrow_path(&text) {
            self.found = true;
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if is_escrow_method(&name) {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

fn is_field_load_fn(name: &str) -> bool {
    let lowered = name.to_lowercase();
    if lowered.starts_with("is_") {
        return false;
    }
    lowered.contains("field_load")
        || lowered.contains("load_field")
        || lowered.contains("deploy_field")
        || lowered.contains("field_update")
}

fn is_unmeasured_boot_fn(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("skip_tpm")
        || lowered.contains("disable_attestation")
        || lowered.contains("bypass_measured_boot")
        || lowered.contains("disable_measured_boot")
}

fn is_unmeasured_boot_name(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("skip_tpm")
        || lowered.contains("disable_attestation")
        || lowered.contains("bypass_measured_boot")
        || lowered.contains("disable_measured_boot")
}

fn is_key_generation_fn(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("generate_mission_key")
        || lowered.contains("generate_field_key")
        || lowered.contains("generate_tactical_key")
        || lowered.contains("generate_classification_key")
        || lowered.contains("generate_comms_key")
        || lowered.contains("generate_crypto_key")
        || lowered.contains("gen_mission_key")
        || lowered.contains("gen_field_key")
        || lowered.contains("gen_tactical_key")
        || lowered.contains("create_mission_key")
        || lowered.contains("create_field_key")
        || lowered.contains("create_tactical_key")
        || lowered.contains("mission_key_generation")
        || lowered.contains("field_key_generation")
        || lowered.contains("tactical_key_generation")
}

fn is_signature_verification_path(text: &str) -> bool {
    let lowered = text.to_lowercase();
    lowered.contains("verify")
        || lowered.contains("signature")
        || lowered.contains("authenticate")
        || lowered.ends_with("::sign")
}

fn is_signature_verification_method(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("verify")
        || lowered.contains("signature")
        || lowered.contains("authenticate")
        || lowered == "sign"
}

fn is_escrow_path(text: &str) -> bool {
    let lowered = text.to_lowercase();
    lowered.contains("escrow")
        || lowered.contains("backup")
        || lowered.contains("recovery")
        || lowered.contains("archive")
}

fn is_escrow_method(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("escrow")
        || lowered.contains("backup")
        || lowered.contains("recover")
        || lowered.contains("archive")
}
