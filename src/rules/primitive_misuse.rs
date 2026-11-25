use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

/// Returns true when the file being scanned is this rule module itself.
///
/// Internal rule definitions reuse the same identifiers the rules look for
/// (e.g. `AesCbc`, `RsaPkcs1v15`, `StaticNonce`), so we skip the file to
/// avoid self-referential false positives.
fn is_primitive_misuse_definition(context: &FileContext<'_>) -> bool {
    context
        .path
        .to_string_lossy()
        .ends_with("src/rules/primitive_misuse.rs")
}

pub static AES_ECB: AesEcb = AesEcb;
pub static AES_CBC: AesCbc = AesCbc;
pub static CUSTOM_RNG: CustomRng = CustomRng;
pub static SMALL_RSA_EXPONENT: SmallRsaExponent = SmallRsaExponent;
pub static NON_APPROVED_EC_CURVE: NonApprovedEcCurve = NonApprovedEcCurve;
pub static RSA_PKCS1V15: RsaPkcs1v15 = RsaPkcs1v15;
pub static MD5_HMAC: Md5Hmac = Md5Hmac;
pub static STATIC_NONCE: StaticNonce = StaticNonce;
pub static DETERMINISTIC_ECDSA: DeterministicEcdsa = DeterministicEcdsa;
pub static WEAK_KDF_PARAMS: WeakKdfParams = WeakKdfParams;

pub struct AesEcb;
pub struct AesCbc;
pub struct CustomRng;
pub struct SmallRsaExponent;
pub struct NonApprovedEcCurve;
pub struct RsaPkcs1v15;
pub struct Md5Hmac;
pub struct StaticNonce;
pub struct DeterministicEcdsa;
pub struct WeakKdfParams;

impl Rule for AesEcb {
    fn id(&self) -> &str {
        "primitive-misuse/aes-ecb"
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
        let mut visitor = MisuseVisitor::new(context, findings, Check::AesEcb);
        visitor.visit_file(context.ast);
    }
}

impl Rule for AesCbc {
    fn id(&self) -> &str {
        "primitive-misuse/aes-cbc"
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
        let mut visitor = MisuseVisitor::new(context, findings, Check::AesCbc);
        visitor.visit_file(context.ast);
    }
}

impl Rule for CustomRng {
    fn id(&self) -> &str {
        "primitive-misuse/custom-rng"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::CustomRng);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SmallRsaExponent {
    fn id(&self) -> &str {
        "primitive-misuse/small-rsa-exponent"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::SmallRsaExponent);
        visitor.visit_file(context.ast);
    }
}

impl Rule for NonApprovedEcCurve {
    fn id(&self) -> &str {
        "primitive-misuse/non-approved-ec-curve"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::NonApprovedEcCurve);
        visitor.visit_file(context.ast);
    }
}

impl Rule for RsaPkcs1v15 {
    fn id(&self) -> &str {
        "primitive-misuse/rsa-pkcs1v15"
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
        let mut visitor = MisuseVisitor::new(context, findings, Check::RsaPkcs1v15);
        visitor.visit_file(context.ast);
    }
}

impl Rule for Md5Hmac {
    fn id(&self) -> &str {
        "primitive-misuse/md5-hmac"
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
        let mut visitor = MisuseVisitor::new(context, findings, Check::Md5Hmac);
        visitor.visit_file(context.ast);
    }
}

impl Rule for StaticNonce {
    fn id(&self) -> &str {
        "primitive-misuse/static-nonce"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::StaticNonce);
        visitor.visit_file(context.ast);
    }
}

impl Rule for DeterministicEcdsa {
    fn id(&self) -> &str {
        "primitive-misuse/deterministic-ecdsa"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::DeterministicEcdsa);
        visitor.visit_file(context.ast);
    }
}

impl Rule for WeakKdfParams {
    fn id(&self) -> &str {
        "primitive-misuse/weak-kdf-params"
    }

    fn default_severity(&self) -> Severity {
        Severity::Info
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MisuseVisitor::new(context, findings, Check::WeakKdfParams);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    AesEcb,
    AesCbc,
    CustomRng,
    SmallRsaExponent,
    NonApprovedEcCurve,
    RsaPkcs1v15,
    Md5Hmac,
    StaticNonce,
    DeterministicEcdsa,
    WeakKdfParams,
}

impl Check {
    fn rule_id(self) -> &'static str {
        match self {
            Check::AesEcb => "primitive-misuse/aes-ecb",
            Check::AesCbc => "primitive-misuse/aes-cbc",
            Check::CustomRng => "primitive-misuse/custom-rng",
            Check::SmallRsaExponent => "primitive-misuse/small-rsa-exponent",
            Check::NonApprovedEcCurve => "primitive-misuse/non-approved-ec-curve",
            Check::RsaPkcs1v15 => "primitive-misuse/rsa-pkcs1v15",
            Check::Md5Hmac => "primitive-misuse/md5-hmac",
            Check::StaticNonce => "primitive-misuse/static-nonce",
            Check::DeterministicEcdsa => "primitive-misuse/deterministic-ecdsa",
            Check::WeakKdfParams => "primitive-misuse/weak-kdf-params",
        }
    }

    fn default_severity(self) -> Severity {
        match self {
            Check::AesEcb => Severity::Deny,
            Check::AesCbc => Severity::Warn,
            Check::CustomRng => Severity::Warn,
            Check::SmallRsaExponent => Severity::Warn,
            Check::NonApprovedEcCurve => Severity::Warn,
            Check::RsaPkcs1v15 => Severity::Warn,
            Check::Md5Hmac => Severity::Deny,
            Check::StaticNonce => Severity::Warn,
            Check::DeterministicEcdsa => Severity::Warn,
            Check::WeakKdfParams => Severity::Info,
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            Check::AesEcb => Confidence::High,
            Check::AesCbc => Confidence::High,
            Check::CustomRng => Confidence::Medium,
            Check::SmallRsaExponent => Confidence::Medium,
            Check::NonApprovedEcCurve => Confidence::Medium,
            Check::RsaPkcs1v15 => Confidence::High,
            Check::Md5Hmac => Confidence::High,
            Check::StaticNonce => Confidence::Medium,
            Check::DeterministicEcdsa => Confidence::Medium,
            Check::WeakKdfParams => Confidence::Low,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Check::AesEcb => {
                "AES-ECB does not provide semantic security and leaks plaintext patterns"
            }
            Check::AesCbc => {
                "AES-CBC provides confidentiality but no authentication and requires an unpredictable IV"
            }
            Check::CustomRng => {
                "Non-standard or custom RNGs may produce predictable or correlated randomness"
            }
            Check::SmallRsaExponent => {
                "RSA public exponent smaller than 65537 can enable low-exponent attacks"
            }
            Check::NonApprovedEcCurve => {
                "Use of a non-approved elliptic curve may not provide the expected security assurances"
            }
            Check::RsaPkcs1v15 => {
                "RSA PKCS#1 v1.5 padding is vulnerable to Bleichenbacher attacks; use OAEP/PSS"
            }
            Check::Md5Hmac => {
                "HMAC-MD5 is no longer collision-resistant enough for keyed message authentication"
            }
            Check::StaticNonce => {
                "Static nonce/IV undermines confidentiality for many modes and ciphers"
            }
            Check::DeterministicEcdsa => {
                "Deterministic ECDSA signatures may leak the private key if the nonce is ever reused or biased"
            }
            Check::WeakKdfParams => {
                "KDF parameters should be reviewed for cost strength (memory, iterations, parallelism)"
            }
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::AesEcb => {
                "ECB encrypts identical blocks to identical ciphertext, revealing structure and enabling replay/block manipulation."
            }
            Check::AesCbc => {
                "CBC mode without authentication is malleable; a predictable IV leaks information about plaintext and padding-oracle attacks can decrypt ciphertext."
            }
            Check::CustomRng => {
                "Weak or deterministic RNGs can leak keys, nonces, and IVs, allowing an attacker to recover plaintext or forge tokens."
            }
            Check::SmallRsaExponent => {
                "Small RSA exponents (e.g., e = 3) enable algebraic attacks such as Hastad's broadcast attack and Franklin-Reiter related-message attacks when padding is misused."
            }
            Check::NonApprovedEcCurve => {
                "Non-approved curves may have unknown weaknesses, invalid group orders, or no standard implementation validation, enabling invalid-curve or discrete-log attacks."
            }
            Check::RsaPkcs1v15 => {
                "Bleichenbacher attacks can decrypt or forge messages by exploiting PKCS#1 v1.5 padding oracles."
            }
            Check::Md5Hmac => {
                "MD5 collisions can be chosen to produce identical HMAC tags for different messages, breaking authentication."
            }
            Check::StaticNonce => {
                "Reusing a nonce with stream ciphers, CTR, GCM, or ChaCha20Poly1305 catastrophically leaks the keystream and enables forgeries."
            }
            Check::DeterministicEcdsa => {
                "Deterministic nonce derivation can leak the signing key if the same message is signed with a biased or weak nonce, or if the randomness source is compromised."
            }
            Check::WeakKdfParams => {
                "Low-cost KDF parameters make offline brute-force attacks feasible against stolen password hashes."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::AesEcb => "Use an authenticated mode such as AES-GCM or ChaCha20Poly1305.",
            Check::AesCbc => {
                "Prefer an AEAD such as AES-GCM or ChaCha20Poly1305; if CBC is required, pair it with HMAC and use a CSPRNG-generated IV."
            }
            Check::CustomRng => {
                "Use a cryptographically secure RNG such as rand::thread_rng (ChaCha12), rand_chacha::ChaCha20Rng, or the OS CSPRNG."
            }
            Check::SmallRsaExponent => {
                "Use RSA public exponent e = 65537 (F4) or another exponent >= 65537 as recommended by FIPS 186-5."
            }
            Check::NonApprovedEcCurve => {
                "Use curves approved by the relevant authority, such as NIST P-256/P-384/P-521, Curve25519/Ed25519, or Brainpool curves."
            }
            Check::RsaPkcs1v15 => "Use RSA-OAEP for encryption and RSA-PSS for signatures.",
            Check::Md5Hmac => "Use HMAC-SHA-256 or HMAC-SHA-384 instead of HMAC-MD5.",
            Check::StaticNonce => {
                "Generate nonces randomly from a CSPRNG and ensure they are unique per key/message."
            }
            Check::DeterministicEcdsa => {
                "Prefer randomized ECDSA with a trustworthy CSPRNG, or use Ed25519/Ed448 which are designed for deterministic nonce derivation."
            }
            Check::WeakKdfParams => {
                "Verify KDF parameters meet current recommendations (e.g., Argon2id m≥19 MiB, t≥2, p≥1; scrypt N≥2^14, r≥8, p≥1)."
            }
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::AesEcb => &["CWE-327", "NIST-SP-800-38A"],
            Check::AesCbc => &["CWE-327", "NIST-SP-800-38A"],
            Check::CustomRng => &["CWE-338", "CWE-335"],
            Check::SmallRsaExponent => &["CWE-780", "CWE-326", "FIPS-186-5"],
            Check::NonApprovedEcCurve => &["CWE-327", "CWE-1240"],
            Check::RsaPkcs1v15 => &["CWE-780", "CWE-327", "Bleichenbacher-1998"],
            Check::Md5Hmac => &["CWE-328", "CWE-327", "RFC-6151"],
            Check::StaticNonce => &["CWE-329", "CWE-330"],
            Check::DeterministicEcdsa => &["CWE-338", "CWE-1244"],
            Check::WeakKdfParams => &["CWE-916", "OWASP-Password-Storage"],
        }
    }
}

struct MisuseVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    check: Check,
}

impl<'a, 'ast> MisuseVisitor<'a, 'ast> {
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
            "<primitive-misuse>",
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

impl<'ast> Visit<'ast> for MisuseVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if is_primitive_misuse_definition(self.context) {
            syn::visit::visit_path(self, node);
            return;
        }
        match self.check {
            Check::AesEcb => {
                if node.segments.iter().any(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "Aes128Ecb" | "Aes256Ecb" | "aes_128_ecb" | "aes_256_ecb"
                    )
                }) {
                    self.emit(node.span());
                }
            }
            Check::AesCbc => {
                if node.segments.iter().any(|s| {
                    let name = s.ident.to_string();
                    name.contains("Cbc") && (name.contains("Aes") || name.contains("aes"))
                }) {
                    self.emit(node.span());
                }
            }
            Check::CustomRng => {
                if node.segments.iter().any(|s| is_custom_rng_path(&s.ident)) {
                    self.emit(node.span());
                }
            }
            Check::NonApprovedEcCurve => {
                if node
                    .segments
                    .iter()
                    .any(|s| is_non_approved_ec_curve(&s.ident))
                {
                    self.emit(node.span());
                }
            }
            Check::RsaPkcs1v15 => {
                if node.segments.iter().any(|s| {
                    s.ident.to_string().contains("Pkcs1v15")
                        || s.ident.to_string().contains("pkcs1v15")
                }) {
                    self.emit(node.span());
                }
            }
            Check::Md5Hmac if is_md5_hmac_path(node) => {
                self.emit(node.span());
            }
            _ => {}
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(self.check, Check::StaticNonce)
            && !is_primitive_misuse_definition(self.context)
            && !is_rule_singleton_static(&node.ty, &node.expr)
        {
            let name = node.ident.to_string();
            if is_static_nonce(&name) && !is_space_static_iv_literal(&name, &node.expr) {
                self.emit(node.span());
            }
        }
        syn::visit::visit_item_static(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if matches!(self.check, Check::StaticNonce)
            && !is_primitive_misuse_definition(self.context)
            && !is_rule_singleton_static(&node.ty, &node.expr)
        {
            let name = node.ident.to_string();
            if is_static_nonce(&name) && !is_space_static_iv_literal(&name, &node.expr) {
                self.emit(node.span());
            }
        }
        syn::visit::visit_item_const(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        match self.check {
            Check::WeakKdfParams => {
                if let syn::Expr::Path(syn::ExprPath { path, .. }) = &*node.func {
                    if path
                        .segments
                        .last()
                        .map(|s| s.ident == "new")
                        .unwrap_or(false)
                    {
                        let text = path
                            .segments
                            .iter()
                            .map(|s| s.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::");
                        if (text.contains("Argon2")
                            || text.contains("argon2")
                            || text.contains("Scrypt")
                            || text.contains("scrypt"))
                            && text.contains("Params")
                        {
                            self.emit(node.span());
                        }
                    }
                }
            }
            Check::SmallRsaExponent => {
                if let syn::Expr::Path(syn::ExprPath { path, .. }) = &*node.func {
                    if path
                        .segments
                        .last()
                        .map(|s| {
                            s.ident == "new_with_exp"
                                || s.ident == "generate_with_e"
                                || s.ident == "from_exponent"
                        })
                        .unwrap_or(false)
                        && has_small_rsa_exponent_arg(&node.args)
                    {
                        self.emit(node.span());
                    }
                }
            }
            _ => {}
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if matches!(self.check, Check::DeterministicEcdsa) {
            let method = node.method.to_string();
            if method.contains("deterministic")
                && (method.contains("sign") || method.contains("prehash"))
            {
                self.emit(node.span());
            }
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

fn is_md5_hmac_path(path: &syn::Path) -> bool {
    for segment in &path.segments {
        if segment.ident != "Hmac" && segment.ident != "hmac" {
            continue;
        }
        if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
            for arg in &args.args {
                if let syn::GenericArgument::Type(ty) = arg {
                    if type_mentions_md5(ty) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn type_mentions_md5(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Path(syn::TypePath { path, .. }) => path
            .segments
            .iter()
            .any(|s| s.ident == "Md5" || s.ident == "md5"),
        syn::Type::Reference(reference) => type_mentions_md5(&reference.elem),
        syn::Type::Paren(paren) => type_mentions_md5(&paren.elem),
        _ => false,
    }
}

fn is_static_nonce(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("nonce")
        || lower == "iv"
        || lower.contains("initialization_vector")
        || lower.contains("initializationvector")
}

/// Suppress overlap with `space-comm/static-iv`, which reports static IV/nonce
/// literals with space-link-specific classification and severity.
fn is_space_static_iv_literal(name: &str, expr: &syn::Expr) -> bool {
    is_space_static_iv_name(name) && is_zero_or_literal_array(expr)
}

fn is_space_static_iv_name(name: &str) -> bool {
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

/// Rule modules expose their singletons as `pub static FOO: Foo = Foo;`.
/// That pattern has secret/nonce-like names, so treat it as a rule definition
/// rather than an active cryptographic misuse.
fn is_rule_singleton_static(ty: &syn::Type, expr: &syn::Expr) -> bool {
    fn last_segment(ty: &syn::Type) -> Option<String> {
        if let syn::Type::Path(syn::TypePath { path, .. }) = ty {
            return path.segments.last().map(|s| s.ident.to_string());
        }
        None
    }

    fn expr_unit_struct(expr: &syn::Expr) -> Option<String> {
        match expr {
            syn::Expr::Path(syn::ExprPath { path, .. }) => {
                path.segments.last().map(|s| s.ident.to_string())
            }
            syn::Expr::Call(call) => match &*call.func {
                syn::Expr::Path(syn::ExprPath { path, .. }) => {
                    path.segments.last().map(|s| s.ident.to_string())
                }
                _ => None,
            },
            _ => None,
        }
    }

    let ty_name = last_segment(ty);
    let expr_name = expr_unit_struct(expr);
    ty_name.is_some() && ty_name == expr_name
}

fn is_zero_or_literal_array(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Array(arr) => !arr.elems.is_empty(),
        syn::Expr::Repeat(_) => true,
        syn::Expr::Reference(reference) => is_zero_or_literal_array(&reference.expr),
        syn::Expr::Cast(cast) => is_zero_or_literal_array(&cast.expr),
        syn::Expr::Paren(paren) => is_zero_or_literal_array(&paren.expr),
        syn::Expr::Group(group) => is_zero_or_literal_array(&group.expr),
        syn::Expr::Block(block) => block.block.stmts.last().is_some_and(|stmt| match stmt {
            syn::Stmt::Expr(expr, _) => is_zero_or_literal_array(expr),
            _ => false,
        }),
        _ => false,
    }
}

fn is_custom_rng_path(ident: &syn::Ident) -> bool {
    let name = ident.to_string();
    let lower = name.to_lowercase();
    matches!(
        name.as_str(),
        "Xorshift"
            | "xorshift"
            | "XorShift"
            | "Mersenne"
            | "mersenne"
            | "Mt19937"
            | "mt19937"
            | "Lcg"
            | "lcg"
            | "Pcg"
            | "pcg"
            | "CustomRng"
            | "FakeRng"
            | "MockRng"
            | "TestRng"
            | "DeterministicRng"
            | "InsecureRng"
    ) || lower.contains("xorshift")
        || lower.contains("mersenne")
        || lower.contains("mt19937")
        || lower == "lcgrand"
        || lower.starts_with("pcg")
}

fn is_non_approved_ec_curve(ident: &syn::Ident) -> bool {
    let name = ident.to_string();
    // Skip all-caps constant names (e.g. catalog tables like SECP256K1_BLS).
    if name
        .chars()
        .all(|c| c.is_uppercase() || c == '_' || c.is_numeric())
    {
        return false;
    }
    let lower = name.to_lowercase();
    matches!(
        name.as_str(),
        "Secp256k1"
            | "secp256k1"
            | "K256"
            | "k256"
            | "BitcoinCurve"
            | "CustomCurve"
            | "M221"
            | "E222"
            | "Curve1174"
            | "Ed448Goldilocks"
    ) || lower.contains("secp256k1")
        || lower == "k256"
        || lower.contains("bitcoincurve")
        || lower.contains("customcurve")
}

fn has_small_rsa_exponent_arg(
    args: &syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>,
) -> bool {
    args.last().is_some_and(expr_contains_small_rsa_exponent)
}

fn expr_contains_small_rsa_exponent(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(lit),
            ..
        }) => lit.base10_parse::<u64>().is_ok_and(|v| v < 65_537),
        syn::Expr::Reference(reference) => expr_contains_small_rsa_exponent(&reference.expr),
        syn::Expr::Call(call) => call.args.iter().any(expr_contains_small_rsa_exponent),
        syn::Expr::MethodCall(call) => call.args.iter().any(expr_contains_small_rsa_exponent),
        syn::Expr::Paren(paren) => expr_contains_small_rsa_exponent(&paren.expr),
        syn::Expr::Group(group) => expr_contains_small_rsa_exponent(&group.expr),
        syn::Expr::Cast(cast) => expr_contains_small_rsa_exponent(&cast.expr),
        _ => false,
    }
}
