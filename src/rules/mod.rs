use std::borrow::Cow;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};

/// AST node categories that a rule is interested in. Used by the engine to skip
/// rules when a file contains none of the relevant node kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeInterest {
    Path,
    ExprCall,
    ExprMethodCall,
    Local,
    ExprAssign,
    Signature,
    ItemStruct,
    ItemEnum,
    ItemUnion,
    /// Always run the rule; no cheap pre-filter is available.
    Any,
}

pub fn short_id_for(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "weak-hash/md5" => Some("CR001"),
        "weak-hash/sha1" => Some("CR002"),
        "weak-cipher/des" => Some("CR003"),
        "weak-cipher/rc4" => Some("CR004"),
        "weak-rsa/key-size" => Some("CR005"),
        "weak-curve/unsafe-curve" => Some("CR006"),
        "rng-misuse/thread-rng" => Some("CR007"),
        "rng-misuse/missing-cryptorng-bound" => Some("CR008"),
        "rng-misuse/predictable-nonce" => Some("CR009"),
        "secret-lifecycle/insecure-debug" => Some("CR010"),
        "secret-lifecycle/insecure-clone" => Some("CR011"),
        "secret-lifecycle/insecure-display" => Some("CR012"),
        "secret-lifecycle/missing-zeroize" => Some("CR013"),
        "secret-lifecycle/insecure-copy" => Some("CR038"),
        "secret-lifecycle/insecure-serialize" => Some("CR039"),
        "secret-lifecycle/taint-exposure" => Some("CR014"),
        "secret-lifecycle/hardcoded-secret" => Some("CR015"),
        "insecure-tls/weak-protocol" => Some("CR016"),
        "pqc/classical-algorithm" => Some("CR017"),
        "ffi-crypto/openssl-weak-symbol" => Some("CR018"),
        "import-blocklist/banned-crate" => Some("CR019"),
        "secret-lifecycle/constant-time" => Some("CR020"),
        "crypto-catalog/primitive" => Some("CR021"),
        "memory-hygiene/static-secret" => Some("CR022"),
        "memory-hygiene/secret-forgotten" => Some("CR023"),
        "memory-hygiene/secret-to-growable-buffer" => Some("CR024"),
        "memory-hygiene/secret-raw-pointer" => Some("CR025"),
        "memory-hygiene/manual-zeroize-raw-ptr" => Some("CR026"),
        "memory-hygiene/secret-clear-fallacy" => Some("CR040"),
        "memory-hygiene/secret-leaked" => Some("CR041"),
        "memory-hygiene/unsafe-secret-boundary" => Some("CR042"),
        "primitive-misuse/aes-ecb" => Some("CR027"),
        "primitive-misuse/rsa-pkcs1v15" => Some("CR028"),
        "primitive-misuse/md5-hmac" => Some("CR029"),
        "primitive-misuse/static-nonce" => Some("CR030"),
        "primitive-misuse/deterministic-ecdsa" => Some("CR031"),
        "primitive-misuse/weak-kdf-params" => Some("CR032"),
        "supply-chain/vulnerable-crypto-crate" => Some("CR033"),
        "supply-chain/deprecated-crypto-crate" => Some("CR034"),
        "supply-chain/unmaintained-crypto-dependency" => Some("CR035"),
        "supply-chain/sbom-metadata" => Some("CR036"),
        "artifact-security/unsigned-release" => Some("CR037"),
        "rng-misuse/nonce-reuse" => Some("CR043"),
        _ => None,
    }
}

pub fn cwe_for(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "weak-hash/md5" => Some("CWE-327"),
        "weak-hash/sha1" => Some("CWE-327"),
        "weak-cipher/des" => Some("CWE-327"),
        "weak-cipher/rc4" => Some("CWE-327"),
        "weak-rsa/key-size" => Some("CWE-326"),
        "weak-curve/unsafe-curve" => Some("CWE-327"),
        "rng-misuse/thread-rng" => Some("CWE-338"),
        "rng-misuse/missing-cryptorng-bound" => Some("CWE-338"),
        "rng-misuse/predictable-nonce" => Some("CWE-323"),
        "rng-misuse/nonce-reuse" => Some("CWE-323"),
        "secret-lifecycle/insecure-debug" => Some("CWE-532"),
        "secret-lifecycle/insecure-clone" => Some("CWE-319"),
        "secret-lifecycle/insecure-display" => Some("CWE-532"),
        "secret-lifecycle/missing-zeroize" => Some("CWE-316"),
        "secret-lifecycle/insecure-copy" => Some("CWE-319"),
        "secret-lifecycle/insecure-serialize" => Some("CWE-532"),
        "secret-lifecycle/taint-exposure" => Some("CWE-532"),
        "secret-lifecycle/constant-time" => Some("CWE-208"),
        "crypto-catalog/primitive" => Some("CWE-327"),
        "secret-lifecycle/hardcoded-secret" => Some("CWE-798"),
        "insecure-tls/weak-protocol" => Some("CWE-326"),
        "pqc/classical-algorithm" => Some("CWE-1240"),
        "ffi-crypto/openssl-weak-symbol" => Some("CWE-327"),
        "memory-hygiene/static-secret" => Some("CWE-316"),
        "memory-hygiene/secret-forgotten" => Some("CWE-316"),
        "memory-hygiene/secret-to-growable-buffer" => Some("CWE-316"),
        "memory-hygiene/secret-raw-pointer" => Some("CWE-316"),
        "memory-hygiene/manual-zeroize-raw-ptr" => Some("CWE-316"),
        "memory-hygiene/secret-clear-fallacy" => Some("CWE-316"),
        "memory-hygiene/secret-leaked" => Some("CWE-316"),
        "memory-hygiene/unsafe-secret-boundary" => Some("CWE-316"),
        "primitive-misuse/aes-ecb" => Some("CWE-327"),
        "primitive-misuse/rsa-pkcs1v15" => Some("CWE-780"),
        "primitive-misuse/md5-hmac" => Some("CWE-328"),
        "primitive-misuse/static-nonce" => Some("CWE-329"),
        "primitive-misuse/deterministic-ecdsa" => Some("CWE-338"),
        "primitive-misuse/weak-kdf-params" => Some("CWE-916"),
        "supply-chain/vulnerable-crypto-crate" => Some("CWE-1104"),
        "supply-chain/deprecated-crypto-crate" => Some("CWE-1104"),
        "supply-chain/unmaintained-crypto-dependency" => Some("CWE-1104"),
        "supply-chain/sbom-metadata" => Some("CWE-1104"),
        "artifact-security/unsigned-release" => Some("CWE-494"),
        _ => None,
    }
}

pub fn standards_for(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        "weak-hash/md5" => &["NIST-SP-800-131A", "RFC-6151", "CWE-327"],
        "weak-hash/sha1" => &["NIST-SP-800-131A", "SHAttered", "CWE-327"],
        "weak-cipher/des" => &["NIST-SP-800-131A", "CWE-327", "Sweet32"],
        "weak-cipher/rc4" => &["RFC-7465", "CWE-327", "RC4-NOMORE"],
        "weak-rsa/key-size" => &["NIST-SP-800-131A", "CWE-326"],
        "weak-curve/unsafe-curve" => &["NIST-SP-800-131A", "RFC-8422", "CWE-327"],
        "rng-misuse/thread-rng" => &["Rust-rand-book", "CWE-338"],
        "rng-misuse/missing-cryptorng-bound" => &["Rust-rand-book", "CWE-338"],
        "rng-misuse/predictable-nonce" => &["CWE-323", "CWE-329"],
        "rng-misuse/nonce-reuse" => &["CWE-323", "NIST-SP-800-38A"],
        "secret-lifecycle/insecure-debug" => &["CWE-532", "CWE-319"],
        "pqc/classical-algorithm" => &["NIST-PQC", "CWE-1240"],
        "ffi-crypto/openssl-weak-symbol" => &["CWE-327", "NIST-SP-800-131A"],
        "secret-lifecycle/insecure-clone" => &["CWE-319"],
        "secret-lifecycle/insecure-display" => &["CWE-532", "CWE-319"],
        "secret-lifecycle/missing-zeroize" => &["CWE-316"],
        "secret-lifecycle/insecure-copy" => &["CWE-319"],
        "secret-lifecycle/insecure-serialize" => &["CWE-532", "CWE-319", "CWE-312"],
        "secret-lifecycle/taint-exposure" => &["CWE-532", "CWE-319", "CWE-311"],
        "secret-lifecycle/constant-time" => &["CWE-208"],
        "secret-lifecycle/hardcoded-secret" => &["CWE-798", "CWE-259"],
        "insecure-tls/weak-protocol" => &["RFC-8996", "BSI-TR-02102-2", "CWE-326"],
        "memory-hygiene/static-secret" => &["CWE-316", "CWE-497"],
        "memory-hygiene/secret-forgotten" => &["CWE-316", "CWE-459"],
        "memory-hygiene/secret-to-growable-buffer" => &["CWE-316", "CWE-312"],
        "memory-hygiene/secret-raw-pointer" => &["CWE-316", "CWE-822"],
        "memory-hygiene/manual-zeroize-raw-ptr" => &["CWE-316"],
        "memory-hygiene/secret-clear-fallacy" => &["CWE-316", "CWE-312"],
        "memory-hygiene/secret-leaked" => &["CWE-316", "CWE-401"],
        "memory-hygiene/unsafe-secret-boundary" => &["CWE-316", "CWE-119"],
        "primitive-misuse/aes-ecb" => &["CWE-327", "NIST-SP-800-38A"],
        "primitive-misuse/rsa-pkcs1v15" => &["CWE-780", "CWE-327", "Bleichenbacher-1998"],
        "primitive-misuse/md5-hmac" => &["CWE-328", "CWE-327", "RFC-6151"],
        "primitive-misuse/static-nonce" => &["CWE-329", "CWE-330"],
        "primitive-misuse/deterministic-ecdsa" => &["CWE-338", "CWE-1244"],
        "primitive-misuse/weak-kdf-params" => &["CWE-916", "OWASP-Password-Storage"],
        "supply-chain/vulnerable-crypto-crate" => &["CWE-1104", "RustSec", "OSV"],
        "supply-chain/deprecated-crypto-crate" => &["CWE-1104"],
        "supply-chain/unmaintained-crypto-dependency" => &["CWE-1104", "RustSec"],
        "supply-chain/sbom-metadata" => &["CWE-1104", "OWASP-SBOM", "CycloneDX"],
        "artifact-security/unsigned-release" => &["CWE-494", "SLSA", "Sigstore"],
        _ => &[],
    }
}

pub mod bip39_words;
pub mod catalog_policy;
pub mod constant_time;
pub mod ffi_crypto;
pub mod hardcoded_secret;
pub mod import_blocklist;
pub mod memory_hygiene;
pub mod missing_cryptorng;
pub mod nonce_reuse;
pub mod pack;
pub mod path_scan;
pub mod pqc_readiness;
pub mod predictable_nonce;
pub mod primitive_misuse;
pub mod rng_misuse;
pub mod sbom;
pub mod secret_lifecycle;
pub mod secret_taint;
pub mod supply_chain;
pub mod weak_cipher;
pub mod weak_curve;
pub mod weak_hash;
pub mod weak_rsa;
pub mod weak_tls;

pub trait Rule: Sync {
    fn id(&self) -> &str;
    fn default_severity(&self) -> Severity;

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn short_id(&self) -> &str {
        short_id_for(self.id()).unwrap_or_else(|| self.id())
    }

    fn interests(&self) -> Cow<'static, [NodeInterest]> {
        Cow::Borrowed(&[NodeInterest::Any])
    }

    fn standards(&self) -> &'static [&'static str] {
        standards_for(self.id())
    }

    fn cwe(&self) -> Option<&'static str> {
        cwe_for(self.id())
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>);
}

pub fn all() -> &'static [&'static dyn Rule] {
    static RULES: &[&dyn Rule] = &[
        &weak_hash::MD5,
        &weak_hash::SHA1,
        &weak_cipher::DES,
        &weak_cipher::RC4,
        &weak_curve::UNSAFE_CURVE,
        &weak_rsa::RSA_KEY_SIZE,
        &rng_misuse::THREAD_RNG,
        &missing_cryptorng::MISSING_CRYPTORNG_BOUND,
        &predictable_nonce::PREDICTABLE_NONCE,
        &nonce_reuse::NONCE_REUSE,
        &secret_lifecycle::INSECURE_DEBUG,
        &secret_lifecycle::INSECURE_CLONE,
        &secret_lifecycle::INSECURE_DISPLAY,
        &secret_lifecycle::INSECURE_COPY,
        &secret_lifecycle::INSECURE_SERIALIZE,
        &secret_lifecycle::MISSING_ZEROIZE,
        &secret_taint::TAINT_EXPOSURE,
        &constant_time::CONSTANT_TIME,
        &hardcoded_secret::HARDCODED_SECRET,
        &weak_tls::WEAK_TLS_PROTOCOL,
        &pqc_readiness::CLASSICAL_ALGORITHM,
        &ffi_crypto::OPENSSL_FFI,
        &import_blocklist::IMPORT_BLOCKLIST,
        &catalog_policy::PRIMITIVE,
        &memory_hygiene::STATIC_SECRET,
        &memory_hygiene::SECRET_FORGOTTEN,
        &memory_hygiene::SECRET_TO_GROWABLE_BUFFER,
        &memory_hygiene::SECRET_RAW_POINTER,
        &memory_hygiene::MANUAL_ZEROIZE_RAW_PTR,
        &memory_hygiene::SECRET_CLEAR_FALLACY,
        &memory_hygiene::SECRET_LEAKED,
        &memory_hygiene::UNSAFE_SECRET_BOUNDARY,
        &primitive_misuse::AES_ECB,
        &primitive_misuse::RSA_PKCS1V15,
        &primitive_misuse::MD5_HMAC,
        &primitive_misuse::STATIC_NONCE,
        &primitive_misuse::DETERMINISTIC_ECDSA,
        &primitive_misuse::WEAK_KDF_PARAMS,
        &supply_chain::VULNERABLE_CRYPTO_CRATE,
        &supply_chain::DEPRECATED_CRYPTO_CRATE,
        &supply_chain::UNMAINTAINED_CRYPTO_DEPENDENCY,
        &sbom::SBOM_METADATA,
        &sbom::UNSIGNED_RELEASE,
    ];
    RULES
}
