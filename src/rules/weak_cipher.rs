use crate::finding::{Confidence, Severity};
use crate::rules::path_scan::{CrateMatch, PathRule, RuleMeta};

pub static DES: PathRule = PathRule {
    meta: RuleMeta {
        rule_id: "weak-cipher/des",
        severity: Severity::Deny,
        confidence: Confidence::High,
        message: "DES and 3DES are insecure",
        attack: "56-bit DES keys are brute-forceable, and 3DES has known meet-in-the-middle \
                     weaknesses (for example Sweet32).",
        help: "Use AES-GCM (aes-gcm) or ChaCha20-Poly1305 (chacha20poly1305).",
        references: &["NIST SP 800-131A Rev. 2", "CWE-327", "Sweet32 (2016)"],
    },
    crate_match: CrateMatch {
        crate_name: "des",
        type_names: &["Des", "TdesEde2", "TdesEde3"],
    },
    openssl_digest: None,
    openssl_cipher_prefixes: &["des"],
};

pub static RC4: PathRule = PathRule {
    meta: RuleMeta {
        rule_id: "weak-cipher/rc4",
        severity: Severity::Deny,
        confidence: Confidence::High,
        message: "RC4 is cryptographically broken",
        attack: "Keystream biases allow plaintext recovery (for example Bar Mitzvah and RC4 \
                     NOMORE).",
        help: "Use AES-GCM (aes-gcm) or ChaCha20-Poly1305 (chacha20poly1305).",
        references: &["RFC 7465", "CWE-327", "RC4 NOMORE (2015)"],
    },
    crate_match: CrateMatch {
        crate_name: "rc4",
        type_names: &["Rc4"],
    },
    openssl_digest: None,
    openssl_cipher_prefixes: &["rc4"],
};
