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
        "pqc/broken-algorithm" => Some("CR044"),
        "pqc/stateful-hash-signature" => Some("CR045"),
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
        "space-comm/sdls-weak-aead" => Some("CR050"),
        "space-comm/static-iv" => Some("CR051"),
        "space-update/unsigned-firmware" => Some("CR052"),
        "space-boot/unsafe-secure-boot" => Some("CR053"),
        "auto-ota/unsigned-update" => Some("CR060"),
        "auto-comm/plain-can-frame" => Some("CR061"),
        "auto-key/hardcoded-ecu-key" => Some("CR062"),
        "mil-update/unsigned-field-load" => Some("CR070"),
        "mil-boot/unmeasured-boot" => Some("CR071"),
        "mil-key/missing-key-escrow" => Some("CR072"),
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
        "pqc/broken-algorithm" => Some("CWE-327"),
        "pqc/stateful-hash-signature" => Some("CWE-1240"),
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
        "space-comm/sdls-weak-aead" => Some("CWE-327"),
        "space-comm/static-iv" => Some("CWE-329"),
        "space-update/unsigned-firmware" => Some("CWE-494"),
        "space-boot/unsafe-secure-boot" => Some("CWE-184"),
        "auto-ota/unsigned-update" => Some("CWE-494"),
        "auto-comm/plain-can-frame" => Some("CWE-319"),
        "auto-key/hardcoded-ecu-key" => Some("CWE-798"),
        "mil-update/unsigned-field-load" => Some("CWE-494"),
        "mil-boot/unmeasured-boot" => Some("CWE-1326"),
        "mil-key/missing-key-escrow" => Some("CWE-320"),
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
        "pqc/broken-algorithm" => &["NIST-PQC", "CWE-327"],
        "pqc/stateful-hash-signature" => &["NIST-SP-800-208", "CWE-1240"],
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
        "space-comm/sdls-weak-aead" => &["CCSDS-355.0-B-2", "CCSDS-350.0-G-3", "CWE-327"],
        "space-comm/static-iv" => &["CCSDS-355.0-B-2", "CWE-329", "CWE-323"],
        "space-update/unsigned-firmware" => &["IEEE-3536-2026", "CWE-494"],
        "space-boot/unsafe-secure-boot" => &["IEEE-3536-2026", "CWE-184"],
        "auto-ota/unsigned-update" => &["ISO/SAE-21434", "UNECE-R156", "CWE-494"],
        "auto-comm/plain-can-frame" => &["ISO/SAE-21434", "EVITA", "CWE-319"],
        "auto-key/hardcoded-ecu-key" => &["ISO/SAE-21434", "HEAVENS", "CWE-798"],
        "mil-update/unsigned-field-load" => &["NIST-SP-800-171", "DISA-STIG", "CWE-494"],
        "mil-boot/unmeasured-boot" => &["NIST-SP-800-155", "DISA-STIG", "CWE-1326"],
        "mil-key/missing-key-escrow" => &["NIST-SP-800-57", "CMMC", "CWE-320"],
        _ => &[],
    }
}

pub mod automotive_crypto;
pub mod bip39_words;
pub mod catalog_policy;
pub mod constant_time;
pub mod ffi_crypto;
pub mod hardcoded_secret;
pub mod import_blocklist;
pub mod memory_hygiene;
pub mod military_crypto;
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
pub mod space_crypto;
pub mod supply_chain;
pub mod weak_cipher;
pub mod weak_curve;
pub mod weak_hash;
pub mod weak_rsa;
pub mod weak_tls;

pub fn exploit_scenario_for(rule_id: &str) -> &'static str {
    match rule_id {
        "weak-hash/md5" => {
            "An attacker who intercepts the digest can craft a collision to impersonate a signed message or tamper with integrity checks."
        }
        "weak-hash/sha1" => {
            "A capable adversary can generate a SHA-1 collision, allowing forged signatures or malicious file replacements."
        }
        "weak-cipher/des" => {
            "An attacker with the ciphertext can brute-force the 56-bit key space and recover plaintext or inject forged blocks."
        }
        "weak-cipher/rc4" => {
            "Statistical biases in RC4 keystream allow an active attacker to recover secrets from many observed ciphertexts."
        }
        "weak-rsa/key-size" => {
            "A resourced attacker can factor a short RSA modulus and decrypt traffic or forge signatures."
        }
        "weak-curve/unsafe-curve" => {
            "An attacker can exploit known curve weaknesses to solve the discrete log and recover private keys."
        }
        "rng-misuse/thread-rng" => {
            "An adversary who shares the runtime can predict or influence non-fork-safe random material."
        }
        "rng-misuse/missing-cryptorng-bound" => {
            "A downgrade to a non-cryptographic generator lets an attacker predict nonces or keys."
        }
        "rng-misuse/predictable-nonce" => {
            "Predictable nonces let an attacker recover encryption keys after observing only a few messages."
        }
        "rng-misuse/nonce-reuse" => {
            "Reusing a nonce with AES-GCM or ChaCha20-Poly1305 leaks plaintext and enables forgery."
        }
        "secret-lifecycle/insecure-debug" => {
            "Sensitive material leaks into log files where an attacker with log access can recover keys or passwords."
        }
        "secret-lifecycle/insecure-clone" => {
            "A cloned secret creates an extra copy that may remain in memory and be extracted by a memory-dump attacker."
        }
        "secret-lifecycle/insecure-display" => {
            "Printing secrets to terminals or logs exposes them to shoulder-surfing and log exfiltration."
        }
        "secret-lifecycle/missing-zeroize" => {
            "After use, secret bytes remain in memory and can be recovered by a post-compromise memory scraper."
        }
        "secret-lifecycle/insecure-copy" => {
            "Implicit byte copies of secrets scatter sensitive material across the address space."
        }
        "secret-lifecycle/insecure-serialize" => {
            "Serialization writes secrets into persistence or wire formats that an attacker can steal."
        }
        "secret-lifecycle/taint-exposure" => {
            "A secret that reaches a public sink is exposed to anyone who can read that sink."
        }
        "secret-lifecycle/hardcoded-secret" => {
            "A secret embedded in source or binaries is recovered by anyone with read access to the repository or artifact."
        }
        "secret-lifecycle/constant-time" => {
            "Timing differences reveal secret bytes to a local or co-located attacker performing a side-channel attack."
        }
        "insecure-tls/weak-protocol" => {
            "A network attacker can downgrade the connection and decrypt or modify traffic in transit."
        }
        "pqc/classical-algorithm" => {
            "A future quantum adversary can retroactively break signatures and key agreement used today."
        }
        "pqc/broken-algorithm" => {
            "An attacker can apply published attacks to recover keys or forge signatures from a broken PQC candidate."
        }
        "pqc/stateful-hash-signature" => {
            "An attacker can exploit a reused one-time hash-signature state to forge signatures."
        }
        "ffi-crypto/openssl-weak-symbol" => {
            "Calling a deprecated or weak OpenSSL symbol exposes the binary to known cryptographic attacks."
        }
        "import-blocklist/banned-crate" => {
            "A banned crypto crate may contain known flaws or unsupported algorithms that an attacker can exploit."
        }
        "crypto-catalog/primitive" => {
            "Using an unapproved primitive lets an attacker target known weaknesses in that algorithm family."
        }
        "memory-hygiene/static-secret" => {
            "A secret stored in static memory is never cleared and may be present in core dumps or leaked binaries."
        }
        "memory-hygiene/secret-forgotten" => {
            "A secret remains reachable in memory because the cleanup path was never executed."
        }
        "memory-hygiene/secret-to-growable-buffer" => {
            "A secret copied into a growable buffer may be reallocated, leaving copies in freed memory."
        }
        "memory-hygiene/secret-raw-pointer" => {
            "Raw-pointer handling can leave secret bytes outside zeroized, managed memory."
        }
        "memory-hygiene/manual-zeroize-raw-ptr" => {
            "Manual zeroization through raw pointers is error-prone and may miss bytes the compiler reorders."
        }
        "memory-hygiene/secret-clear-fallacy" => {
            "Believing a clear or reset removes the secret leaves older copies intact for memory forensics."
        }
        "memory-hygiene/secret-leaked" => {
            "A secret is copied into an untyped or shared buffer where it cannot be reliably erased."
        }
        "memory-hygiene/unsafe-secret-boundary" => {
            "An unsafe boundary can read or write secret memory in ways that bypass Rust's protections."
        }
        "primitive-misuse/aes-ecb" => {
            "Identical plaintext blocks produce identical ciphertext, leaking patterns to anyone with ciphertext access."
        }
        "primitive-misuse/rsa-pkcs1v15" => {
            "Padding-oracle attacks can forge signatures or decrypt RSA ciphertexts."
        }
        "primitive-misuse/md5-hmac" => {
            "MD5 collisions undermine the MAC, allowing an attacker to forge authenticated messages."
        }
        "primitive-misuse/static-nonce" => {
            "A fixed nonce destroys confidentiality for all messages encrypted under the same key."
        }
        "primitive-misuse/deterministic-ecdsa" => {
            "A biased or repeated nonce leaks the private signing key from signatures."
        }
        "primitive-misuse/weak-kdf-params" => {
            "Low iteration counts let an offline attacker brute-force passwords at high speed."
        }
        "supply-chain/vulnerable-crypto-crate" => {
            "A known vulnerability in a crypto dependency is inherited by the shipped binary."
        }
        "supply-chain/deprecated-crypto-crate" => {
            "An unmaintained crate will not receive fixes for future cryptographic attacks."
        }
        "supply-chain/unmaintained-crypto-dependency" => {
            "Unpatched transitive dependencies expose the project to public exploit chains."
        }
        "supply-chain/sbom-metadata" => {
            "Missing SBOM metadata prevents rapid incident response when a dependency is compromised."
        }
        "artifact-security/unsigned-release" => {
            "An unsigned artifact can be replaced by a malicious build without detection."
        }
        "space-comm/sdls-weak-aead" => {
            "Unauthenticated CTR/CBC ciphertext can be tampered with or replayed over the space link."
        }
        "space-comm/static-iv" => {
            "A fixed or zero IV collapses confidentiality and enables replay attacks against space packets."
        }
        "space-update/unsigned-firmware" => {
            "A compromised update channel lets an attacker flash malicious firmware and persist on the spacecraft."
        }
        "space-boot/unsafe-secure-boot" => {
            "Disabling secure boot allows an attacker to load an unsigned boot image and break the root of trust."
        }
        "auto-ota/unsigned-update" => {
            "A compromised OTA channel lets an attacker flash malicious firmware to safety-relevant ECUs."
        }
        "auto-comm/plain-can-frame" => {
            "Forged unauthenticated CAN frames can manipulate vehicle actuators or disable safety functions."
        }
        "auto-key/hardcoded-ecu-key" => {
            "Fleet-wide keys extracted from one ECU image can unlock diagnostic functions or clone other vehicles."
        }
        "mil-update/unsigned-field-load" => {
            "A compromised supply or field channel lets an attacker deploy a malicious load to tactical systems."
        }
        "mil-boot/unmeasured-boot" => {
            "An attacker can boot an unauthorized image and operate below the detection threshold of the system."
        }
        "mil-key/missing-key-escrow" => {
            "Key loss destroys access to encrypted mission data with no recovery path."
        }
        _ => {
            "An attacker who can reach the affected code path may exploit the cryptographic weakness to undermine confidentiality, integrity, or authentication."
        }
    }
}

pub fn mitre_for(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        "weak-hash/md5" => &["T1550", "T1565"],
        "weak-hash/sha1" => &["T1550", "T1565"],
        "weak-cipher/des" => &["T1573.001", "T1027.013"],
        "weak-cipher/rc4" => &["T1573.001", "T1027.013"],
        "weak-rsa/key-size" => &["T1552.004", "T1550"],
        "weak-curve/unsafe-curve" => &["T1552.004", "T1550"],
        "rng-misuse/thread-rng" => &["T1120", "T1005"],
        "rng-misuse/missing-cryptorng-bound" => &["T1120", "T1005"],
        "rng-misuse/predictable-nonce" => &["T1120", "T1552.004"],
        "rng-misuse/nonce-reuse" => &["T1486", "T1573.001"],
        "secret-lifecycle/insecure-debug" => &["T1552.001", "T1071"],
        "secret-lifecycle/insecure-clone" => &["T1003", "T1552.004"],
        "secret-lifecycle/insecure-display" => &["T1552.001", "T1071"],
        "secret-lifecycle/missing-zeroize" => &["T1003", "T1552.004"],
        "secret-lifecycle/insecure-copy" => &["T1003", "T1552.004"],
        "secret-lifecycle/insecure-serialize" => &["T1552.001", "T1567"],
        "secret-lifecycle/taint-exposure" => &["T1552.001", "T1567"],
        "secret-lifecycle/hardcoded-secret" => &["T1552.001", "T1027.013"],
        "secret-lifecycle/constant-time" => &["T1120", "T1003"],
        "insecure-tls/weak-protocol" => &["T1573.001", "T1071"],
        "pqc/classical-algorithm" => &["T1592", "T1552.004"],
        "pqc/broken-algorithm" => &["T1588.002", "T1573.001"],
        "pqc/stateful-hash-signature" => &["T1552.004", "T1600.001"],
        "ffi-crypto/openssl-weak-symbol" => &["T1573.001", "T1550"],
        "import-blocklist/banned-crate" => &["T1195.001", "T1588.002"],
        "crypto-catalog/primitive" => &["T1588.002", "T1573.001"],
        "memory-hygiene/static-secret" => &["T1003", "T1552.004"],
        "memory-hygiene/secret-forgotten" => &["T1003", "T1552.004"],
        "memory-hygiene/secret-to-growable-buffer" => &["T1003", "T1552.004"],
        "memory-hygiene/secret-raw-pointer" => &["T1003", "T1552.004"],
        "memory-hygiene/manual-zeroize-raw-ptr" => &["T1003", "T1552.004"],
        "memory-hygiene/secret-clear-fallacy" => &["T1003", "T1552.004"],
        "memory-hygiene/secret-leaked" => &["T1003", "T1552.004"],
        "memory-hygiene/unsafe-secret-boundary" => &["T1003", "T1552.004"],
        "primitive-misuse/aes-ecb" => &["T1573.001", "T1027.013"],
        "primitive-misuse/rsa-pkcs1v15" => &["T1550", "T1552.004"],
        "primitive-misuse/md5-hmac" => &["T1550", "T1565"],
        "primitive-misuse/static-nonce" => &["T1486", "T1573.001"],
        "primitive-misuse/deterministic-ecdsa" => &["T1552.004", "T1550"],
        "primitive-misuse/weak-kdf-params" => &["T1110", "T1552.004"],
        "supply-chain/vulnerable-crypto-crate" => &["T1195.001", "T1588.002"],
        "supply-chain/deprecated-crypto-crate" => &["T1195.001", "T1588.002"],
        "supply-chain/unmaintained-crypto-dependency" => &["T1195.001", "T1588.002"],
        "supply-chain/sbom-metadata" => &["T1195.001", "T1213"],
        "artifact-security/unsigned-release" => &["T1195.002", "T1587.001"],
        _ => &["T1592"],
    }
}

pub fn sparta_for(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        "space-comm/sdls-weak-aead" => &["ST0003", "ST0009", "SV-AC-3"],
        "space-comm/static-iv" => &["ST0003", "ST0006", "SV-IT-2"],
        "space-update/unsigned-firmware" => &["ST0003", "ST0005", "ST0009"],
        "space-boot/unsafe-secure-boot" => &["ST0003", "ST0006", "SV-MA-3"],
        _ => &[],
    }
}

pub fn cvss_for(rule_id: &str) -> (f64, &'static str) {
    match rule_id {
        "weak-hash/md5" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "weak-hash/sha1" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "weak-cipher/des" => (
            7.4,
            "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "weak-cipher/rc4" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "weak-rsa/key-size" => (
            7.4,
            "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "weak-curve/unsafe-curve" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "rng-misuse/thread-rng" => (
            6.8,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "rng-misuse/missing-cryptorng-bound" => (
            6.5,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "rng-misuse/predictable-nonce" => (
            7.7,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "rng-misuse/nonce-reuse" => (
            8.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/insecure-debug" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/insecure-clone" => (
            5.5,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/insecure-display" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/missing-zeroize" => (
            5.5,
            "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/insecure-copy" => (
            5.5,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/insecure-serialize" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/taint-exposure" => (
            6.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/hardcoded-secret" => (
            8.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "secret-lifecycle/constant-time" => (
            5.9,
            "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "insecure-tls/weak-protocol" => (
            7.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "pqc/classical-algorithm" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "pqc/broken-algorithm" => (
            9.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "pqc/stateful-hash-signature" => (
            7.4,
            "CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "ffi-crypto/openssl-weak-symbol" => (
            7.3,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "import-blocklist/banned-crate" => (
            6.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "crypto-catalog/primitive" => (
            6.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/static-secret" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/secret-forgotten" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/secret-to-growable-buffer" => (
            5.7,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/secret-raw-pointer" => (
            5.9,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/manual-zeroize-raw-ptr" => (
            5.9,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/secret-clear-fallacy" => (
            5.5,
            "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/secret-leaked" => (
            5.9,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "memory-hygiene/unsafe-secret-boundary" => (
            6.2,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/aes-ecb" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/rsa-pkcs1v15" => (
            7.4,
            "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/md5-hmac" => (
            7.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/static-nonce" => (
            7.7,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/deterministic-ecdsa" => (
            8.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "primitive-misuse/weak-kdf-params" => (
            7.0,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "supply-chain/vulnerable-crypto-crate" => (
            8.0,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "supply-chain/deprecated-crypto-crate" => (
            6.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "supply-chain/unmaintained-crypto-dependency" => (
            6.8,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "supply-chain/sbom-metadata" => (
            5.0,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
        "artifact-security/unsigned-release" => (
            7.0,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "space-comm/sdls-weak-aead" => (
            8.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "space-comm/static-iv" => (
            8.1,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:H/SC:N/SI:N/SA:N",
        ),
        "space-update/unsigned-firmware" => (
            8.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "space-boot/unsafe-secure-boot" => (
            8.2,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "auto-ota/unsigned-update" => (
            8.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "auto-comm/plain-can-frame" => (
            7.9,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "auto-key/hardcoded-ecu-key" => (
            8.1,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "mil-update/unsigned-field-load" => (
            8.6,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "mil-boot/unmeasured-boot" => (
            7.8,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ),
        "mil-key/missing-key-escrow" => (
            5.5,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
        ),
        _ => (
            5.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        ),
    }
}

pub fn d3fend_for(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        "weak-hash/md5" | "weak-hash/sha1" => &["D3-SU", "D3-MAN"],
        "weak-cipher/des" | "weak-cipher/rc4" => &["D3-MENCR", "D3-SU"],
        "weak-rsa/key-size" | "weak-curve/unsafe-curve" => &["D3-MENCR", "D3-CP"],
        "rng-misuse/thread-rng"
        | "rng-misuse/missing-cryptorng-bound"
        | "rng-misuse/predictable-nonce"
        | "rng-misuse/nonce-reuse" => &["D3-CP", "D3-MAN"],
        "secret-lifecycle/insecure-debug"
        | "secret-lifecycle/insecure-display"
        | "secret-lifecycle/insecure-serialize"
        | "secret-lifecycle/taint-exposure" => &["D3-MENCR", "D3-FE"],
        "secret-lifecycle/insecure-clone"
        | "secret-lifecycle/insecure-copy"
        | "secret-lifecycle/missing-zeroize"
        | "secret-lifecycle/hardcoded-secret" => &["D3-FE", "D3-MAN"],
        "secret-lifecycle/constant-time" => &["D3-CP", "D3-MAN"],
        "insecure-tls/weak-protocol" => &["D3-MENCR", "D3-SU"],
        "pqc/classical-algorithm" => &["D3-SU", "D3-MAN"],
        "pqc/broken-algorithm" => &["D3-MAN", "D3-CP"],
        "pqc/stateful-hash-signature" => &["D3-MAN", "D3-CP"],
        "ffi-crypto/openssl-weak-symbol" => &["D3-SU", "D3-MAN"],
        "import-blocklist/banned-crate" => &["D3-SU", "D3-MAN"],
        "crypto-catalog/primitive" => &["D3-SU", "D3-MAN"],
        "memory-hygiene/static-secret"
        | "memory-hygiene/secret-forgotten"
        | "memory-hygiene/secret-to-growable-buffer"
        | "memory-hygiene/secret-raw-pointer"
        | "memory-hygiene/manual-zeroize-raw-ptr"
        | "memory-hygiene/secret-clear-fallacy"
        | "memory-hygiene/secret-leaked"
        | "memory-hygiene/unsafe-secret-boundary" => &["D3-FE", "D3-MAN"],
        "primitive-misuse/aes-ecb"
        | "primitive-misuse/rsa-pkcs1v15"
        | "primitive-misuse/md5-hmac"
        | "primitive-misuse/static-nonce"
        | "primitive-misuse/deterministic-ecdsa"
        | "primitive-misuse/weak-kdf-params" => &["D3-MENCR", "D3-CP"],
        "supply-chain/vulnerable-crypto-crate"
        | "supply-chain/deprecated-crypto-crate"
        | "supply-chain/unmaintained-crypto-dependency"
        | "supply-chain/sbom-metadata" => &["D3-SU", "D3-MAN"],
        "artifact-security/unsigned-release" => &["D3-FE", "D3-MAN"],
        "space-comm/sdls-weak-aead" | "space-comm/static-iv" => &["D3-MENCR", "D3-CP"],
        "space-update/unsigned-firmware" | "space-boot/unsafe-secure-boot" => &["D3-FE", "D3-SU"],
        "auto-ota/unsigned-update" | "auto-key/hardcoded-ecu-key" => &["D3-FE", "D3-MAN"],
        "auto-comm/plain-can-frame" => &["D3-MENCR", "D3-CP"],
        "mil-update/unsigned-field-load" | "mil-boot/unmeasured-boot" => &["D3-FE", "D3-SU"],
        "mil-key/missing-key-escrow" => &["D3-MAN", "D3-FE"],
        _ => &[],
    }
}

pub fn red_team_procedure_for(rule_id: &str) -> &'static str {
    match rule_id {
        "weak-hash/md5" => {
            "Craft an MD5 collision with a tool such as hashclash, produce two documents with the same digest, and replace the legitimate signed document with the malicious one."
        }
        "weak-hash/sha1" => {
            "Generate a SHA-1 chosen-prefix collision and present the colliding file as the original to bypass integrity checks."
        }
        "weak-cipher/des" | "weak-cipher/rc4" => {
            "Capture ciphertext encrypted with the weak cipher and decrypt it using brute-force or statistical bias attacks, then re-encrypt chosen plaintext under the recovered key."
        }
        "weak-rsa/key-size" => {
            "Factor the short RSA modulus with a GPU or cloud factorization job, derive the private key, and decrypt traffic or forge signatures."
        }
        "weak-curve/unsafe-curve" => {
            "Solve the discrete-log problem on the weak curve and recover the private key to impersonate the legitimate signer."
        }
        "rng-misuse/thread-rng" | "rng-misuse/missing-cryptorng-bound" => {
            "Predict or influence the non-fork-safe RNG output in a shared runtime, then derive keys or nonces that the application will use."
        }
        "rng-misuse/predictable-nonce" => {
            "Infer the nonce generation pattern from a few observed messages and recover the encryption key through nonce reuse cryptanalysis."
        }
        "rng-misuse/nonce-reuse" => {
            "Force or wait for nonce reuse in AES-GCM/ChaCha20-Poly1305, xor known plaintext with ciphertext to recover other messages, and forge tags."
        }
        "secret-lifecycle/insecure-debug"
        | "secret-lifecycle/insecure-display"
        | "secret-lifecycle/insecure-serialize"
        | "secret-lifecycle/taint-exposure" => {
            "Trigger the diagnostic or serialization path that prints the secret, then collect the leaked value from logs, error pages, or network captures."
        }
        "secret-lifecycle/insecure-clone"
        | "secret-lifecycle/insecure-copy"
        | "secret-lifecycle/missing-zeroize" => {
            "Dump process memory after secret use and search for the key material that was never cleared from the heap or stack."
        }
        "secret-lifecycle/hardcoded-secret" => {
            "Extract the embedded credential from source, compiled binaries, or containers and use it to authenticate as the service principal."
        }
        "secret-lifecycle/constant-time" => {
            "Measure timing differences in secret-dependent comparisons across many inputs to recover the secret byte by byte."
        }
        "insecure-tls/weak-protocol" => {
            "Position on the network path and downgrade the TLS handshake to a weak protocol, then decrypt or modify traffic in transit."
        }
        "pqc/classical-algorithm" => {
            "Record today's classical signatures or key exchanges so they can be decrypted or forged once a cryptographically relevant quantum computer is available."
        }
        "pqc/broken-algorithm" => {
            "Target the broken PQC candidate with the published classical attack to recover keys or forge signatures before deployment reaches production."
        }
        "pqc/stateful-hash-signature" => {
            "Force state reuse in an LMS/XMSS deployment through concurrent signing or restored backups, then forge signatures with the exposed one-time key state."
        }
        "ffi-crypto/openssl-weak-symbol" => {
            "Link or replace the weak OpenSSL symbol at load time and exploit the known algorithm weakness against the application."
        }
        "import-blocklist/banned-crate" => {
            "Introduce the banned crate into the dependency tree via a malicious or confused transitive dependency and exploit its known flaw."
        }
        "crypto-catalog/primitive" => {
            "Target the unapproved primitive with an attack specific to that algorithm family while the organization assumes catalog compliance."
        }
        "memory-hygiene/static-secret" => {
            "Read the secret from static storage in the binary or a core dump, where it remains indefinitely."
        }
        "memory-hygiene/secret-forgotten"
        | "memory-hygiene/secret-to-growable-buffer"
        | "memory-hygiene/secret-raw-pointer"
        | "memory-hygiene/manual-zeroize-raw-ptr"
        | "memory-hygiene/secret-clear-fallacy"
        | "memory-hygiene/secret-leaked"
        | "memory-hygiene/unsafe-secret-boundary" => {
            "Trigger the code path that leaves secret bytes in unmanaged or shared memory, then read them via memory dump or unsafe access."
        }
        "primitive-misuse/aes-ecb" => {
            "Build a codebook of ECB blocks from known plaintext and substitute blocks to manipulate encrypted content without knowing the key."
        }
        "primitive-misuse/rsa-pkcs1v15" => {
            "Submit millions of crafted RSA-PKCS#1 v1.5 ciphertexts and observe padding-oracle responses to decrypt or forge signatures."
        }
        "primitive-misuse/md5-hmac" => {
            "Compute an MD5 collision and use the colliding message to forge an HMAC-MD5 authentication tag."
        }
        "primitive-misuse/static-nonce" => {
            "Collect many ciphertexts encrypted under the same nonce and perform XOR-based traffic analysis or forgery."
        }
        "primitive-misuse/deterministic-ecdsa" => {
            "Recover the nonce from biased or repeated signatures and solve for the private signing key."
        }
        "primitive-misuse/weak-kdf-params" => {
            "Brute-force the weak key-derivation parameters offline with GPUs after obtaining a password hash or backup."
        }
        "supply-chain/vulnerable-crypto-crate"
        | "supply-chain/deprecated-crypto-crate"
        | "supply-chain/unmaintained-crypto-dependency" => {
            "Exploit the known vulnerability in the crypto dependency through the application's normal usage of that crate."
        }
        "supply-chain/sbom-metadata" => {
            "Use the missing SBOM metadata to delay incident response while hiding the true dependency graph."
        }
        "artifact-security/unsigned-release" => {
            "Replace the unsigned release artifact with a malicious build and rely on the lack of verification to get it deployed."
        }
        "space-comm/sdls-weak-aead" => {
            "Capture a space-link frame, flip bits in unauthenticated CTR/CBC ciphertext, and retransmit it to test command injection."
        }
        "space-comm/static-iv" => {
            "Collect multiple frames encrypted under the same IV and xor known plaintext against ciphertext to recover the keystream."
        }
        "space-update/unsigned-firmware" => {
            "Intercept or spoof an over-the-air firmware update and install a malicious image that persists across reboots."
        }
        "space-boot/unsafe-secure-boot" => {
            "Trigger the production bypass or supply a malicious boot image and gain control before the operating system loads."
        }
        "auto-ota/unsigned-update" => {
            "Intercept the OTA payload or compromise the update server and install a malicious ECU image."
        }
        "auto-comm/plain-can-frame" => {
            "Connect to the CAN bus and inject forged frames to manipulate actuators or suppress safety warnings."
        }
        "auto-key/hardcoded-ecu-key" => {
            "Dump the ECU firmware, extract the hardcoded key, and use it to authenticate to other ECUs or clone a key fob."
        }
        "mil-update/unsigned-field-load" => {
            "Interdict the field-load distribution chain and replace a legitimate load with a trojanized one."
        }
        "mil-boot/unmeasured-boot" => {
            "Boot a modified kernel or hypervisor on a fielded device and exfiltrate data without tripping attestation."
        }
        "mil-key/missing-key-escrow" => {
            "Trigger a key-loss event that denies operators access to encrypted mission data."
        }
        _ => {
            "Leverage the identified cryptographic weakness to undermine confidentiality, integrity, or authentication on the affected code path."
        }
    }
}

pub fn blue_team_for(rule_id: &str) -> &'static str {
    match rule_id {
        "weak-hash/md5" => {
            "Alert on any build or runtime invocation of MD5; treat resulting artifacts as untrusted until re-signed with SHA-256 or better."
        }
        "weak-hash/sha1" => {
            "Log SHA-1 usage in build pipelines and require a migration ticket before release."
        }
        "weak-cipher/des" | "weak-cipher/rc4" => {
            "Detect DES/RC4 imports in dependency trees and block at the repository gate."
        }
        "weak-rsa/key-size" => {
            "Scan binaries and configs for RSA key lengths below 2048 bits; rotate keys that fail."
        }
        "weak-curve/unsafe-curve" => {
            "Inventory elliptic-curve usage and reject curves not on the approved list."
        }
        "rng-misuse/thread-rng"
        | "rng-misuse/missing-cryptorng-bound"
        | "rng-misuse/predictable-nonce"
        | "rng-misuse/nonce-reuse" => {
            "Monitor CI for non-cryptographic RNG imports and flag static or repeated nonce values."
        }
        "secret-lifecycle/insecure-debug"
        | "secret-lifecycle/insecure-display"
        | "secret-lifecycle/insecure-serialize"
        | "secret-lifecycle/taint-exposure" => {
            "Ship logs to a SIEM and alert when secret patterns are emitted by application code."
        }
        "secret-lifecycle/insecure-clone"
        | "secret-lifecycle/insecure-copy"
        | "secret-lifecycle/missing-zeroize" => {
            "Use memory-dump scanning in staging to verify secrets are cleared after use."
        }
        "secret-lifecycle/hardcoded-secret" => {
            "Run secret-scanning on every commit and rotate any credential found in source."
        }
        "secret-lifecycle/constant-time" => {
            "Profile sensitive comparison routines with constant-time checkers during CI."
        }
        "insecure-tls/weak-protocol" => {
            "Capture TLS handshakes and alert on protocol versions below TLS 1.3."
        }
        "pqc/classical-algorithm" => {
            "Track PQC migration status per service and report quantum-vulnerable assets."
        }
        "pqc/broken-algorithm" => {
            "Alert on broken/discarded PQC identifiers and block deployments that reference them."
        }
        "pqc/stateful-hash-signature" => {
            "Monitor stateful signature deployments for state persistence, backup restores, and concurrent signer misuse."
        }
        "ffi-crypto/openssl-weak-symbol" => {
            "Audit linked OpenSSL symbols in release binaries against an approved symbol list."
        }
        "import-blocklist/banned-crate" => {
            "Enforce the crate blocklist in dependency review and SBOM gates."
        }
        "crypto-catalog/primitive" => {
            "Compare declared primitives against the organizational crypto catalog quarterly."
        }
        "memory-hygiene/static-secret"
        | "memory-hygiene/secret-forgotten"
        | "memory-hygiene/secret-to-growable-buffer"
        | "memory-hygiene/secret-raw-pointer"
        | "memory-hygiene/manual-zeroize-raw-ptr"
        | "memory-hygiene/secret-clear-fallacy"
        | "memory-hygiene/secret-leaked"
        | "memory-hygiene/unsafe-secret-boundary" => {
            "Use valgrind-like memory checks and core-dump analysis in release tests."
        }
        "primitive-misuse/aes-ecb"
        | "primitive-misuse/rsa-pkcs1v15"
        | "primitive-misuse/md5-hmac"
        | "primitive-misuse/static-nonce"
        | "primitive-misuse/deterministic-ecdsa"
        | "primitive-misuse/weak-kdf-params" => {
            "Add lint gates that reject these anti-patterns before merge."
        }
        "supply-chain/vulnerable-crypto-crate"
        | "supply-chain/deprecated-crypto-crate"
        | "supply-chain/unmaintained-crypto-dependency" => {
            "Subscribe to RustSec and OSV feeds; fail builds on new advisories."
        }
        "supply-chain/sbom-metadata" => {
            "Require CycloneDX/SPDX SBOM generation for every release artifact."
        }
        "artifact-security/unsigned-release" => {
            "Verify signatures before deployment and alert on unsigned releases."
        }
        "space-comm/sdls-weak-aead" => {
            "Mandate AES-GCM or AES-CTR+HMAC/CMAC/GMAC for space links and block unauthenticated CTR/CBC imports."
        }
        "space-comm/static-iv" => {
            "Generate IVs from a CSPRNG or monotonic counter with bounds checking; add unit tests that assert uniqueness."
        }
        "space-update/unsigned-firmware" => {
            "Require Ed25519 or RSA-PSS signature verification in the update design and test with a deliberately bad signature."
        }
        "space-boot/unsafe-secure-boot" => {
            "Remove secure-boot bypass flags from production builds and verify the boot chain with hardware root-of-trust tests."
        }
        "auto-ota/unsigned-update" => {
            "Gate every ECU flash with signature verification and rollback protection; include a negative test for tampered images."
        }
        "auto-comm/plain-can-frame" => {
            "Adopt SecOC freshness values and MACs on safety-relevant CAN frames; log authentication failures."
        }
        "auto-key/hardcoded-ecu-key" => {
            "Use a vehicle key manager or HSM provisioning flow and scan firmware binaries for embedded key patterns."
        }
        "mil-update/unsigned-field-load" => {
            "Require code-signed field loads and verify signatures in a staged environment before deployment."
        }
        "mil-boot/unmeasured-boot" => {
            "Enable TPM/TEE measured boot and alert when measurements diverge from the baseline."
        }
        "mil-key/missing-key-escrow" => {
            "Document escrow, recovery, and split-knowledge procedures for every key type in the system."
        }
        _ => {
            "Add a detection rule for this anti-pattern and review occurrences in the next security sprint."
        }
    }
}

pub fn sdlc_for(rule_id: &str) -> &'static str {
    match rule_id {
        "weak-hash/md5" | "weak-hash/sha1" => {
            "Replace with SHA-256 or SHA-3 during design review; add a CI rule that denies new MD5/SHA1 imports."
        }
        "weak-cipher/des" | "weak-cipher/rc4" => {
            "Choose AES-256-GCM or ChaCha20-Poly1305 at the design stage and remove legacy ciphers."
        }
        "weak-rsa/key-size" => {
            "Mandate RSA 2048+ or Ed25519 in the crypto standards document and enforce in unit tests."
        }
        "weak-curve/unsafe-curve" => {
            "Maintain an approved-curve list and review it during threat modeling."
        }
        "rng-misuse/thread-rng"
        | "rng-misuse/missing-cryptorng-bound"
        | "rng-misuse/predictable-nonce"
        | "rng-misuse/nonce-reuse" => {
            "Use CryptoRng traits, a CSPRNG, and unique nonces generated from a counter or random source."
        }
        "secret-lifecycle/insecure-debug"
        | "secret-lifecycle/insecure-display"
        | "secret-lifecycle/insecure-serialize" => {
            "Implement custom safe Debug/Display traits and forbid serialization of secret types."
        }
        "secret-lifecycle/insecure-clone" | "secret-lifecycle/insecure-copy" => {
            "Wrap secrets in zeroizing types that deny Clone/Copy by default."
        }
        "secret-lifecycle/missing-zeroize" => {
            "Adopt the zeroize crate and add drop/zeroize tests for every secret type."
        }
        "secret-lifecycle/hardcoded-secret" => {
            "Store secrets in a vault or environment; scan history and rotate exposed values."
        }
        "secret-lifecycle/constant-time" => {
            "Use constant-time comparison crates and review timing-critical code."
        }
        "secret-lifecycle/taint-exposure" => {
            "Build a taint-aware API that prevents secrets from reaching public sinks."
        }
        "insecure-tls/weak-protocol" => {
            "Disable TLS 1.0/1.1 and configure modern cipher suites in client and server code."
        }
        "pqc/classical-algorithm" => {
            "Add a PQC migration roadmap and pilot ML-KEM and ML-DSA replacements."
        }
        "pqc/broken-algorithm" => {
            "Remove broken PQC candidates and replace with NIST-standardized ML-KEM, ML-DSA, or SLH-DSA."
        }
        "pqc/stateful-hash-signature" => {
            "Implement monotonic persistent state with concurrency controls for LMS/XMSS, or migrate to stateless ML-DSA/SLH-DSA."
        }
        "ffi-crypto/openssl-weak-symbol" => {
            "Maintain an FFI allowlist and review native crypto bindings in code review."
        }
        "import-blocklist/banned-crate" => {
            "Publish and enforce a banned-crate policy in cargo-deny or a custom gate."
        }
        "crypto-catalog/primitive" => {
            "Maintain a crypto catalog; require architecture review for deviations."
        }
        "memory-hygiene/static-secret"
        | "memory-hygiene/secret-forgotten"
        | "memory-hygiene/secret-to-growable-buffer"
        | "memory-hygiene/secret-raw-pointer"
        | "memory-hygiene/manual-zeroize-raw-ptr"
        | "memory-hygiene/secret-clear-fallacy"
        | "memory-hygiene/secret-leaked"
        | "memory-hygiene/unsafe-secret-boundary" => {
            "Model secrets as explicit resources with guaranteed zeroization and unsafe-code review."
        }
        "primitive-misuse/aes-ecb" => {
            "Use authenticated encryption with a unique IV for every encryption operation."
        }
        "primitive-misuse/rsa-pkcs1v15" => {
            "Adopt RSA-OAEP for encryption and RSA-PSS for signatures."
        }
        "primitive-misuse/md5-hmac" => "Replace HMAC-MD5 with HMAC-SHA-256.",
        "primitive-misuse/static-nonce" => {
            "Generate nonces randomly or from a monotonic counter; never hardcode them."
        }
        "primitive-misuse/deterministic-ecdsa" => {
            "Use RFC 6979 deterministic nonce generation or a high-quality random source."
        }
        "primitive-misuse/weak-kdf-params" => {
            "Set Argon2id, scrypt, or PBKDF2 with at least 600k iterations."
        }
        "supply-chain/vulnerable-crypto-crate"
        | "supply-chain/deprecated-crypto-crate"
        | "supply-chain/unmaintained-crypto-dependency" => {
            "Run cargo-deny, RustSec, and OSV checks in CI; pin and audit dependencies."
        }
        "supply-chain/sbom-metadata" => {
            "Generate SBOMs in CI and store them with each release artifact."
        }
        "artifact-security/unsigned-release" => {
            "Sign release artifacts with Sigstore or an organizational key and verify in deployment pipelines."
        }
        "space-comm/sdls-weak-aead" => {
            "Adopt AES-GCM for space links or pair AES-CTR with an approved MAC; capture the decision in the crypto catalog."
        }
        "space-comm/static-iv" => {
            "Use a CSPRNG or a counter-initialized IV and add tests that reject all-zero or repeated IVs."
        }
        "space-update/unsigned-firmware" => {
            "Design the update service to verify an asymmetric signature before flashing; include a negative test for forged images."
        }
        "space-boot/unsafe-secure-boot" => {
            "Remove bypass flags from release builds and add boot-chain attestation tests to qualification runs."
        }
        "auto-ota/unsigned-update" => {
            "Design the OTA service with mandatory signature verification and rollback protection from the first release."
        }
        "auto-comm/plain-can-frame" => {
            "Specify authenticated CAN frames in the network architecture and verify with bus-monitor tests."
        }
        "auto-key/hardcoded-ecu-key" => {
            "Replace hardcoded keys with provisioning scripts and add binary scans to CI to catch regressions."
        }
        "mil-update/unsigned-field-load" => {
            "Design the deployment pipeline to require signed loads and include negative tests for tampered artifacts."
        }
        "mil-boot/unmeasured-boot" => {
            "Add measured-boot requirements to the system security plan and test attestation failures in qualification."
        }
        "mil-key/missing-key-escrow" => {
            "Make escrow and recovery part of the key-management design review checklist."
        }
        _ => "Document the approved alternative and add a regression test for this anti-pattern.",
    }
}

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

    fn exploit_scenario(&self) -> &'static str {
        exploit_scenario_for(self.id())
    }

    fn mitre_techniques(&self) -> &'static [&'static str] {
        mitre_for(self.id())
    }

    fn sparta_techniques(&self) -> &'static [&'static str] {
        sparta_for(self.id())
    }

    fn d3fend_techniques(&self) -> &'static [&'static str] {
        d3fend_for(self.id())
    }

    fn cvss(&self) -> (f64, &'static str) {
        cvss_for(self.id())
    }

    fn blue_team(&self) -> &'static str {
        blue_team_for(self.id())
    }

    fn red_team_procedure(&self) -> &'static str {
        red_team_procedure_for(self.id())
    }

    fn sdlc(&self) -> &'static str {
        sdlc_for(self.id())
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
        &pqc_readiness::BROKEN_PQC_ALGORITHM,
        &pqc_readiness::STATEFUL_HASH_SIGNATURE,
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
        &primitive_misuse::AES_CBC,
        &primitive_misuse::CUSTOM_RNG,
        &primitive_misuse::SMALL_RSA_EXPONENT,
        &primitive_misuse::NON_APPROVED_EC_CURVE,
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
        &space_crypto::SDLS_WEAK_AEAD,
        &space_crypto::STATIC_IV,
        &space_crypto::UNSIGNED_FIRMWARE_UPDATE,
        &space_crypto::UNSAFE_SECURE_BOOT,
        &automotive_crypto::UNSIGNED_OTA,
        &automotive_crypto::PLAIN_CAN_FRAME,
        &automotive_crypto::HARDCODED_ECU_KEY,
        &military_crypto::UNSIGNED_FIELD_LOAD,
        &military_crypto::UNMEASURED_BOOT,
        &military_crypto::MISSING_KEY_ESCROW,
    ];
    RULES
}
