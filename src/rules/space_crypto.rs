use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

pub static SDLS_WEAK_AEAD: SdlsWeakAead = SdlsWeakAead;
pub static STATIC_IV: StaticIv = StaticIv;
pub static UNSIGNED_FIRMWARE_UPDATE: UnsignedFirmwareUpdate = UnsignedFirmwareUpdate;
pub static UNSAFE_SECURE_BOOT: UnsafeSecureBoot = UnsafeSecureBoot;

pub struct SdlsWeakAead;
pub struct StaticIv;
pub struct UnsignedFirmwareUpdate;
pub struct UnsafeSecureBoot;

impl Rule for SdlsWeakAead {
    fn id(&self) -> &str {
        "space-comm/sdls-weak-aead"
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
        let mut visitor = SpaceVisitor::new(context, findings, Check::SdlsWeakAead);
        visitor.visit_file(context.ast);
    }
}

impl Rule for StaticIv {
    fn id(&self) -> &str {
        "space-comm/static-iv"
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
        let mut visitor = SpaceVisitor::new(context, findings, Check::StaticIv);
        visitor.visit_file(context.ast);
    }
}

impl Rule for UnsignedFirmwareUpdate {
    fn id(&self) -> &str {
        "space-update/unsigned-firmware"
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
        let mut visitor = SpaceVisitor::new(context, findings, Check::UnsignedFirmwareUpdate);
        visitor.visit_file(context.ast);
    }
}

impl Rule for UnsafeSecureBoot {
    fn id(&self) -> &str {
        "space-boot/unsafe-secure-boot"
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
        let mut visitor = SpaceVisitor::new(context, findings, Check::UnsafeSecureBoot);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    SdlsWeakAead,
    StaticIv,
    UnsignedFirmwareUpdate,
    UnsafeSecureBoot,
}

impl Check {
    fn rule_id(self) -> &'static str {
        match self {
            Check::SdlsWeakAead => "space-comm/sdls-weak-aead",
            Check::StaticIv => "space-comm/static-iv",
            Check::UnsignedFirmwareUpdate => "space-update/unsigned-firmware",
            Check::UnsafeSecureBoot => "space-boot/unsafe-secure-boot",
        }
    }

    fn default_severity(self) -> Severity {
        match self {
            Check::SdlsWeakAead => Severity::Deny,
            Check::StaticIv => Severity::Deny,
            Check::UnsignedFirmwareUpdate => Severity::Deny,
            Check::UnsafeSecureBoot => Severity::Deny,
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            Check::SdlsWeakAead => Confidence::High,
            Check::StaticIv => Confidence::Medium,
            Check::UnsignedFirmwareUpdate => Confidence::Medium,
            Check::UnsafeSecureBoot => Confidence::High,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Check::SdlsWeakAead => {
                "Space data links require authenticated encryption (AES-GCM) or AES-CTR with a separate MAC"
            }
            Check::StaticIv => {
                "Static or all-zero initialization vector/nonce undermines space-link confidentiality and anti-replay"
            }
            Check::UnsignedFirmwareUpdate => {
                "In-orbit firmware update path does not verify a cryptographic signature"
            }
            Check::UnsafeSecureBoot => {
                "Secure boot bypass exposes flight software to malicious or corrupted boot images"
            }
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::SdlsWeakAead => {
                "Unauthenticated CTR/CBC ciphertext can be tampered with or replayed to inject commands or corrupt telemetry."
            }
            Check::StaticIv => {
                "A fixed or zero IV collapses the security of stream-cipher modes and AEADs, allowing keystream recovery and replay attacks."
            }
            Check::UnsignedFirmwareUpdate => {
                "An attacker who compromises the update channel can flash malicious firmware and persist on the spacecraft."
            }
            Check::UnsafeSecureBoot => {
                "Disabling secure boot lets an attacker load an unsigned or modified boot image, breaking the root of trust."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::SdlsWeakAead => {
                "Use AES-GCM (preferred per CCSDS SDLS) or combine AES-CTR with HMAC-SHA-256, CMAC-AES, or GMAC."
            }
            Check::StaticIv => {
                "Generate a unique IV/nonce for every message from a CSPRNG or a monotonic counter combined with a per-key salt."
            }
            Check::UnsignedFirmwareUpdate => {
                "Verify an Ed25519, RSA-PSS, or ECDSA signature over the firmware image before writing it to non-volatile memory."
            }
            Check::UnsafeSecureBoot => {
                "Remove production code paths that can disable secure boot; enforce signature verification on every boot stage."
            }
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::SdlsWeakAead => {
                &["CCSDS 355.0-B-2", "CCSDS 350.0-G-3", "CWE-327", "SPARTA-SV-AC-3"]
            }
            Check::StaticIv => &["CCSDS 355.0-B-2", "CWE-329", "CWE-323", "SPARTA-ST0003"],
            Check::UnsignedFirmwareUpdate => {
                &["IEEE 3536-2026", "CWE-494", "SPARTA-ST0005", "SPARTA-ST0003"]
            }
            Check::UnsafeSecureBoot => {
                &["IEEE 3536-2026", "CWE-184", "SPARTA-ST0003", "SPARTA-ST0006"]
            }
        }
    }
}

struct SpaceVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    check: Check,
}

impl<'a, 'ast> SpaceVisitor<'a, 'ast> {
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
            "<space-crypto>",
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

impl<'ast> Visit<'ast> for SpaceVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if matches!(self.check, Check::SdlsWeakAead) {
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
            if is_unauthenticated_cipher(&text, &ident) {
                self.emit(node.span());
            }
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if matches!(self.check, Check::StaticIv)
            && is_iv_name(&node.ident.to_string())
            && is_zero_or_literal_array(&node.expr)
        {
            self.emit(node.span());
        }
        syn::visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(self.check, Check::StaticIv) && is_iv_name(&node.ident.to_string()) {
            if is_zero_or_literal_array(&node.expr) {
                self.emit(node.span());
            }
        }
        syn::visit::visit_item_static(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if matches!(self.check, Check::StaticIv) {
            if let Some(pat_ident) = extract_pat_ident(&node.pat) {
                if is_iv_name(&pat_ident) {
                    if let Some(init) = &node.init {
                        if is_zero_or_literal_array(&init.expr) {
                            self.emit(node.span());
                        }
                    }
                }
            }
        }
        syn::visit::visit_local(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if matches!(self.check, Check::UnsignedFirmwareUpdate) {
            let name = node.sig.ident.to_string();
            if is_firmware_update_fn(&name) {
                let mut verifier = SignatureVerifier { found: false };
                verifier.visit_block(&node.block);
                if !verifier.found {
                    self.emit(node.sig.ident.span());
                }
            }
        }
        if matches!(self.check, Check::UnsafeSecureBoot) {
            let name = node.sig.ident.to_string();
            if is_secure_boot_bypass_name(&name) {
                self.emit(node.sig.ident.span());
            }
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        if matches!(self.check, Check::UnsafeSecureBoot) {
            if let Some(ident) = &node.ident {
                if is_secure_boot_bypass_name(&ident.to_string()) {
                    self.emit(ident.span());
                }
            }
        }
        syn::visit::visit_field(self, node);
    }

    fn visit_fn_arg(&mut self, node: &'ast syn::FnArg) {
        if matches!(self.check, Check::UnsafeSecureBoot) {
            if let syn::FnArg::Typed(pat_type) = node {
                if let syn::Pat::Ident(pat_ident) = &*pat_type.pat {
                    if is_secure_boot_bypass_name(&pat_ident.ident.to_string()) {
                        self.emit(pat_ident.ident.span());
                    }
                }
            }
        }
        syn::visit::visit_fn_arg(self, node);
    }
}

fn is_unauthenticated_cipher(path_text: &str, ident: &str) -> bool {
    let ctr = [
        "Aes128Ctr",
        "Aes256Ctr",
        "Aes128Ctr64Be",
        "Aes256Ctr64Be",
        "aes_128_ctr",
        "aes_256_ctr",
        "Ctr128",
        "Ctr64BE",
    ];
    let cbc = [
        "Aes128Cbc",
        "Aes256Cbc",
        "aes_128_cbc",
        "aes_256_cbc",
        "Cbc",
    ];
    let ofb = ["Aes128Ofb", "Aes256Ofb", "Ofb"];

    ctr.iter().any(|s| ident.eq(*s) || path_text.contains(s))
        || cbc.iter().any(|s| ident.eq(*s) || path_text.contains(s))
        || ofb.iter().any(|s| ident.eq(*s) || path_text.contains(s))
}

fn is_iv_name(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered == "iv"
        || lowered == "nonce"
        || lowered.contains("initialization_vector")
        || lowered.contains("_iv_")
        || lowered.ends_with("_iv")
        || lowered.starts_with("iv_")
        || lowered.ends_with("_nonce")
        || lowered.starts_with("nonce_")
}

fn is_zero_or_literal_array(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Array(arr) => {
            // Treat any array literal as a static IV for space-link rules.
            !arr.elems.is_empty()
        }
        syn::Expr::Repeat(_) => {
            // [x; N] repeat expressions are also static array literals.
            true
        }
        syn::Expr::Reference(reference) => is_zero_or_literal_array(&reference.expr),
        syn::Expr::Cast(cast) => is_zero_or_literal_array(&cast.expr),
        syn::Expr::Block(block) => block.block.stmts.last().map_or(false, |stmt| match stmt {
            syn::Stmt::Expr(expr, _) => is_zero_or_literal_array(expr),
            _ => false,
        }),
        _ => false,
    }
}

fn extract_pat_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
        syn::Pat::Reference(reference) => extract_pat_ident(&reference.pat),
        syn::Pat::Type(pat_type) => extract_pat_ident(&pat_type.pat),
        _ => None,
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

fn is_firmware_update_fn(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("firmware_update")
        || lowered.contains("update_firmware")
        || lowered.contains("ota_update")
        || lowered.contains("apply_update")
        || lowered.contains("reprogram")
}

fn is_secure_boot_bypass_name(name: &str) -> bool {
    let lowered = name.to_lowercase();
    lowered.contains("skip_secure_boot")
        || lowered.contains("disable_secure_boot")
        || lowered.contains("bypass_secure_boot")
        || lowered.contains("secure_boot_off")
}
