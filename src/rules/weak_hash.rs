use crate::finding::{Confidence, Severity};
use crate::rules::path_scan::{CrateMatch, PathRule, RuleMeta};

pub static MD5: PathRule = PathRule {
    meta: RuleMeta {
        rule_id: "weak-hash/md5",
        severity: Severity::Deny,
        confidence: Confidence::High,
        message: "MD5 is cryptographically broken",
        attack: "Collision attacks allow forged certificates, signatures, and integrity checks \
                     (for example SHAttered and Flame).",
        help: "Use SHA-256 (sha2::Sha256), SHA-3, or BLAKE3; never use MD5 for authentication \
                   or integrity.",
        references: &["NIST SP 800-131A Rev. 2", "RFC 6151", "CWE-327"],
    },
    crate_match: CrateMatch {
        crate_name: "md5",
        type_names: &["Md5"],
    },
    openssl_digest: Some("md5"),
    openssl_cipher_prefixes: &[],
};

pub static SHA1: PathRule = PathRule {
    meta: RuleMeta {
        rule_id: "weak-hash/sha1",
        severity: Severity::Deny,
        confidence: Confidence::High,
        message: "SHA-1 is cryptographically broken",
        attack: "Chosen-prefix collision attacks (for example SHAttered) allow forged \
                     artifacts. SHA-1 is deprecated for signatures, certificates, and integrity \
                     checks.",
        help: "Use SHA-256 (sha2::Sha256), SHA-3, or BLAKE3 instead of SHA-1.",
        references: &["NIST SP 800-131A Rev. 2", "SHAttered (2017)", "CWE-327"],
    },
    crate_match: CrateMatch {
        crate_name: "sha1",
        type_names: &["Sha1"],
    },
    openssl_digest: Some("sha1"),
    openssl_cipher_prefixes: &[],
};
