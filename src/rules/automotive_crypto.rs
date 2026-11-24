use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

pub static UNSIGNED_OTA: UnsignedOta = UnsignedOta;
pub static PLAIN_CAN_FRAME: PlainCanFrame = PlainCanFrame;
pub static HARDCODED_ECU_KEY: HardcodedEcuKey = HardcodedEcuKey;

pub struct UnsignedOta;
pub struct PlainCanFrame;
pub struct HardcodedEcuKey;

impl Rule for UnsignedOta {
    fn id(&self) -> &str {
        "auto-ota/unsigned-update"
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
        let mut visitor = AutoVisitor::new(context, findings, Check::UnsignedOta);
        visitor.visit_file(context.ast);
    }
}

impl Rule for PlainCanFrame {
    fn id(&self) -> &str {
        "auto-comm/plain-can-frame"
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
        let mut visitor = AutoVisitor::new(context, findings, Check::PlainCanFrame);
        visitor.visit_file(context.ast);
    }
}

impl Rule for HardcodedEcuKey {
    fn id(&self) -> &str {
        "auto-key/hardcoded-ecu-key"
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
        let mut visitor = AutoVisitor::new(context, findings, Check::HardcodedEcuKey);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    UnsignedOta,
    PlainCanFrame,
    HardcodedEcuKey,
}

impl Check {
    fn rule_id(self) -> &'static str {
        match self {
            Check::UnsignedOta => "auto-ota/unsigned-update",
            Check::PlainCanFrame => "auto-comm/plain-can-frame",
            Check::HardcodedEcuKey => "auto-key/hardcoded-ecu-key",
        }
    }

    fn default_severity(self) -> Severity {
        match self {
            Check::UnsignedOta => Severity::Deny,
            Check::PlainCanFrame => Severity::Deny,
            Check::HardcodedEcuKey => Severity::Deny,
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            Check::UnsignedOta => Confidence::Medium,
            Check::PlainCanFrame => Confidence::High,
            Check::HardcodedEcuKey => Confidence::High,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Check::UnsignedOta => {
                "Over-the-air ECU update does not verify a cryptographic signature"
            }
            Check::PlainCanFrame => {
                "Plain CAN frame transmission lacks authentication or encryption"
            }
            Check::HardcodedEcuKey => "ECU or vehicle key material is hardcoded in source",
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::UnsignedOta => {
                "An attacker on the diagnostic or cellular link can flash malicious firmware to safety-relevant ECUs."
            }
            Check::PlainCanFrame => {
                "An attacker on the vehicle bus can inject forged CAN frames because the payload has no MAC or encryption."
            }
            Check::HardcodedEcuKey => {
                "A key embedded in the binary can be extracted from any ECU image and reused across the fleet."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::UnsignedOta => {
                "Verify an ECDSA, Ed25519, or RSA-PSS signature over the OTA image before flashing."
            }
            Check::PlainCanFrame => {
                "Use authenticated CAN frames (e.g., SecOC, CANsec) or encrypt sensitive bus traffic."
            }
            Check::HardcodedEcuKey => {
                "Provision ECU keys at manufacturing or runtime from a secure key manager; never commit them to source."
            }
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::UnsignedOta => &["ISO/SAE-21434", "UNECE-R156", "CWE-494"],
            Check::PlainCanFrame => &["ISO/SAE-21434", "EVITA", "CWE-319"],
            Check::HardcodedEcuKey => &["ISO/SAE-21434", "HEAVENS", "CWE-798"],
        }
    }
}

struct AutoVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    check: Check,
}

impl<'a, 'ast> AutoVisitor<'a, 'ast> {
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
            "<automotive-crypto>",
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

impl<'ast> Visit<'ast> for AutoVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if matches!(self.check, Check::PlainCanFrame) {
            let text = node
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            let ident = node
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if is_plain_can_path(&text, &ident) {
                self.emit(node.span());
            }
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if matches!(self.check, Check::HardcodedEcuKey)
            && is_ecu_key_name(&node.ident.to_string())
            && !is_rule_marker(&node.ty, &node.expr)
        {
            self.emit(node.span());
        }
        syn::visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(self.check, Check::HardcodedEcuKey)
            && is_ecu_key_name(&node.ident.to_string())
            && !is_rule_marker(&node.ty, &node.expr)
        {
            self.emit(node.span());
        }
        syn::visit::visit_item_static(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if matches!(self.check, Check::UnsignedOta) {
            let name = node.sig.ident.to_string();
            if is_ota_update_fn(&name) {
                let mut verifier = SignatureVerifier { found: false };
                verifier.visit_block(&node.block);
                if !verifier.found {
                    self.emit(node.sig.ident.span());
                }
            }
        }
        syn::visit::visit_item_fn(self, node);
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

fn is_plain_can_path(path_text: &str, ident: &str) -> bool {
    let lowered_path = path_text.to_lowercase();
    let lowered_ident = ident.to_lowercase();
    [
        "send_plain",
        "without_mac",
        "unauthenticated_can",
        "CanBus::send_unencrypted",
    ]
    .iter()
    .any(|s| lowered_ident.eq(&s.to_lowercase()) || lowered_path.contains(&s.to_lowercase()))
}

fn is_ecu_key_name(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered == "ecu_key"
        || lowered == "vehicle_key"
        || lowered == "can_key"
        || lowered == "ecu_secret"
        || lowered.contains("_ecu_key")
        || lowered.contains("_vehicle_key")
        || lowered.contains("_can_key")
}

fn is_ota_update_fn(name: &str) -> bool {
    let lowered = name.to_lowercase();
    if lowered.starts_with("is_") {
        return false;
    }
    lowered.contains("ota_update")
        || lowered.contains("update_ecu")
        || lowered.contains("flash_ecu")
        || lowered.contains("ecu_update")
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

fn is_rule_marker(ty: &syn::Type, expr: &syn::Expr) -> bool {
    let type_name = type_last_ident(ty);
    if let syn::Expr::Path(path) = expr {
        let expr_name = path.path.segments.last().map(|s| s.ident.to_string());
        if type_name.is_some() && type_name == expr_name {
            return true;
        }
    }
    false
}

fn type_last_ident(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(type_path) = ty {
        return type_path.path.segments.last().map(|s| s.ident.to_string());
    }
    None
}
