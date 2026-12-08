use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::inventory::PrimitiveFamily;

/// Compliance stance of a primitive under a given authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    /// Explicitly approved for new code.
    Approved,
    /// Allowed for interoperability but being phased out.
    Transitional,
    /// Deprecated; should be migrated away from.
    Legacy,
    /// Not allowed.
    Forbidden,
}

impl std::fmt::Display for Approval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Approved => "approved",
            Self::Transitional => "transitional",
            Self::Legacy => "legacy",
            Self::Forbidden => "forbidden",
        };
        f.write_str(label)
    }
}

/// Guidance for a single primitive under a single authority.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recommendation {
    pub approval: Approval,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    pub note: String,
}

impl Recommendation {
    fn new(approval: Approval, replacement: Option<&str>, note: &str) -> Self {
        Self {
            approval,
            replacement: replacement.map(|s| s.to_string()),
            note: note.to_string(),
        }
    }
}

/// A collection of recommendations published by a standards body or organization.
#[derive(Clone, Debug)]
pub struct Catalog {
    pub authority: String,
    recommendations: HashMap<(PrimitiveFamily, String), Recommendation>,
}

impl Catalog {
    /// Look up guidance for a primitive. If none exists, the primitive is
    /// assumed to be approved with no specific guidance.
    pub fn recommend(&self, family: PrimitiveFamily, name: &str) -> Recommendation {
        self.recommendations
            .get(&(family, name.to_string()))
            .or_else(|| {
                self.recommendations
                    .iter()
                    .find_map(|((entry_family, entry_name), rec)| {
                        (*entry_family == family && entry_name.eq_ignore_ascii_case(name))
                            .then_some(rec)
                    })
            })
            .cloned()
            .unwrap_or_else(|| {
                Recommendation::new(
                    Approval::Approved,
                    None,
                    "No specific guidance for this authority.",
                )
            })
    }

    /// Load a catalog from an optional authority name and optional custom file.
    ///
    /// If a file is supplied it takes precedence. Otherwise a built-in authority
    /// is selected (`authority` defaults to [`DEFAULT_AUTHORITY`]).
    pub fn load(authority: Option<&str>, file: Option<&Path>) -> Result<Self> {
        if let Some(path) = file {
            let content = fs::read_to_string(path).with_context(|| {
                format!("cannot read recommendation catalog {}", path.display())
            })?;
            return Self::from_toml(&content).with_context(|| {
                format!("cannot parse recommendation catalog {}", path.display())
            });
        }

        let authority = authority.unwrap_or(DEFAULT_AUTHORITY);
        Self::builtin(authority)
            .with_context(|| format!("unknown recommendation authority '{authority}'"))
    }

    /// Load a built-in catalog by authority name.
    pub fn builtin(authority: &str) -> Option<Self> {
        match authority {
            "nist-sp-800-131a" => Some(nist_sp_800_131a()),
            "bsi" => Some(bsi()),
            "cnsa-2.0" => Some(cnsa_2_0()),
            "anssi" => Some(anssi()),
            "sogis" => Some(sogis()),
            "pci-dss-v4" => Some(pci_dss_v4()),
            "enisa-2024" => Some(enisa_2024()),
            "mozilla-modern" => Some(mozilla_modern()),
            "asd" => Some(asd()),
            "ethereum-pqc" => Some(ethereum_pqc()),
            _ => None,
        }
    }

    /// Iterate over all entries in the catalog.
    pub fn entries(&self) -> impl Iterator<Item = (PrimitiveFamily, &str, &Recommendation)> + '_ {
        self.recommendations
            .iter()
            .map(|((family, name), rec)| (*family, name.as_str(), rec))
    }

    /// Render the catalog grouped by primitive family.
    pub fn render(&self) -> String {
        let mut by_family: BTreeMap<PrimitiveFamily, Vec<(&str, &Recommendation)>> =
            BTreeMap::new();
        for (family, name, rec) in self.entries() {
            by_family.entry(family).or_default().push((name, rec));
        }

        let mut output = format!("Recommendation catalog: {}\n\n", self.authority);
        for (family, mut entries) in by_family {
            entries.sort_by_key(|(a, _)| *a);
            let header = family.to_string();
            output.push_str(&format!("{}\n", header));
            output.push_str(&"-".repeat(header.len()));
            output.push('\n');
            for (name, rec) in entries {
                let replacement = rec.replacement.as_deref().unwrap_or("-");
                output.push_str(&format!(
                    "  {:<25} {:<12} -> {}  {}\n",
                    name,
                    rec.approval.to_string(),
                    replacement,
                    rec.note
                ));
            }
            output.push('\n');
        }
        output
    }

    /// Parse a catalog from a TOML description.
    pub fn from_toml(content: &str) -> Result<Self> {
        let file: CatalogFile = toml::from_str(content)?;
        let mut recommendations = HashMap::new();
        for entry in file.recommendations {
            recommendations.insert(
                (entry.family, entry.name),
                Recommendation {
                    approval: entry.approval,
                    replacement: entry.replacement,
                    note: entry.note,
                },
            );
        }
        Ok(Self {
            authority: file.authority,
            recommendations,
        })
    }
}

/// Default recommendation authority when none is configured.
pub const DEFAULT_AUTHORITY: &str = "nist-sp-800-131a";

/// List of built-in authorities.
pub const BUILT_IN_AUTHORITIES: &[&str] = &[
    "nist-sp-800-131a",
    "bsi",
    "cnsa-2.0",
    "anssi",
    "sogis",
    "pci-dss-v4",
    "enisa-2024",
    "mozilla-modern",
    "asd",
    "ethereum-pqc",
];

/// Human-readable descriptions of built-in authorities.
pub const BUILT_IN_DESCRIPTIONS: &[(&str, &str)] = &[
    ("nist-sp-800-131a", "NIST SP 800-131A Rev. 2 (default)"),
    ("bsi", "BSI technical guidelines (TR-02102)"),
    ("cnsa-2.0", "NSA CNSA 2.0 suite"),
    ("anssi", "French ANSSI cryptographic guidelines"),
    ("sogis", "SOGIS Agreed Cryptographic Mechanisms (eIDAS)"),
    ("pci-dss-v4", "PCI DSS v4.0 cryptographic requirements"),
    ("enisa-2024", "ENISA 2024 recommendations"),
    ("mozilla-modern", "Mozilla SSL Configuration (modern)"),
    (
        "asd",
        "Australian Signals Directorate ISM cryptography guidelines",
    ),
    (
        "ethereum-pqc",
        "Ethereum Foundation post-quantum hash and signature guidance",
    ),
];

#[derive(Debug, Deserialize)]
struct CatalogFile {
    authority: String,
    #[serde(default)]
    recommendations: Vec<CatalogFileEntry>,
}

#[derive(Debug, Deserialize)]
struct CatalogFileEntry {
    family: PrimitiveFamily,
    name: String,
    approval: Approval,
    #[serde(default)]
    replacement: Option<String>,
    #[serde(default)]
    note: String,
}

type CatalogRec = (
    PrimitiveFamily,
    &'static str,
    Approval,
    Option<&'static str>,
    &'static str,
);

fn build_catalog(authority: &'static str, recs: &[CatalogRec]) -> Catalog {
    let mut recommendations = HashMap::new();
    for (family, name, approval, replacement, note) in recs {
        recommendations.insert(
            (*family, name.to_string()),
            Recommendation::new(*approval, *replacement, note),
        );
    }
    Catalog {
        authority: authority.to_string(),
        recommendations,
    }
}

const HASH_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Hash,
        "MD5",
        Approval::Forbidden,
        Some("SHA-256"),
        "MD5 is cryptographically broken and disallowed.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-1",
        Approval::Forbidden,
        Some("SHA-256"),
        "SHA-1 is deprecated for digital signatures and collision-prone.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-256",
        Approval::Approved,
        None,
        "SHA-256 is widely approved.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-384",
        Approval::Approved,
        None,
        "SHA-384 is widely approved.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-512",
        Approval::Approved,
        None,
        "SHA-512 is widely approved.",
    ),
];

const SHA3_SHAKE: &[CatalogRec] = &[
    (
        PrimitiveFamily::Hash,
        "SHA-3-256",
        Approval::Approved,
        None,
        "SHA-3-256 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-3-384",
        Approval::Approved,
        None,
        "SHA-3-384 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-3-512",
        Approval::Approved,
        None,
        "SHA-3-512 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHAKE128",
        Approval::Approved,
        None,
        "SHAKE128 is a NIST-approved extendable-output function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHAKE256",
        Approval::Approved,
        None,
        "SHAKE256 is a NIST-approved extendable-output function.",
    ),
];

const BLAKE_FAMILY: &[CatalogRec] = &[
    (
        PrimitiveFamily::Hash,
        "BLAKE2b",
        Approval::Approved,
        None,
        "BLAKE2b is considered secure and widely used.",
    ),
    (
        PrimitiveFamily::Hash,
        "BLAKE2s",
        Approval::Approved,
        None,
        "BLAKE2s is considered secure and widely used.",
    ),
    (
        PrimitiveFamily::Hash,
        "BLAKE3",
        Approval::Approved,
        None,
        "BLAKE3 is considered secure and widely used.",
    ),
];

const KECCAK: &[CatalogRec] = &[(
    PrimitiveFamily::Hash,
    "Keccak-256",
    Approval::Approved,
    None,
    "Keccak-256 is Ethereum's chosen general-purpose hash for the post-quantum roadmap.",
)];

const ETHEREUM_PQC_OVERRIDES: &[CatalogRec] = &[
    (
        PrimitiveFamily::Hash,
        "SHA-256",
        Approval::Transitional,
        Some("Keccak-256"),
        "Ethereum's post-quantum roadmap prefers Keccak-256 over SHA-256.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-384",
        Approval::Transitional,
        Some("Keccak-256 or SHA-3-384"),
        "Ethereum's post-quantum roadmap prefers Keccak-256.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-512",
        Approval::Transitional,
        Some("Keccak-256 or SHA-3-512"),
        "Ethereum's post-quantum roadmap prefers Keccak-256.",
    ),
    (
        PrimitiveFamily::Hash,
        "BLAKE2b",
        Approval::Transitional,
        Some("Keccak-256"),
        "Ethereum's post-quantum roadmap prefers Keccak-256 over BLAKE2b.",
    ),
    (
        PrimitiveFamily::Hash,
        "BLAKE2s",
        Approval::Transitional,
        Some("Keccak-256"),
        "Ethereum's post-quantum roadmap prefers Keccak-256 over BLAKE2s.",
    ),
    (
        PrimitiveFamily::Hash,
        "BLAKE3",
        Approval::Transitional,
        Some("Keccak-256"),
        "Ethereum's post-quantum roadmap prefers Keccak-256 over BLAKE3.",
    ),
    (
        PrimitiveFamily::Signature,
        "ECDSA",
        Approval::Transitional,
        Some("ML-DSA or hash-based signatures"),
        "ECDSA is not post-quantum; Ethereum's roadmap replaces it with hash-based signatures.",
    ),
    (
        PrimitiveFamily::Signature,
        "RSA",
        Approval::Transitional,
        Some("ML-DSA or hash-based signatures"),
        "RSA is not post-quantum; Ethereum's roadmap replaces it with hash-based signatures.",
    ),
    (
        PrimitiveFamily::Signature,
        "Ed25519",
        Approval::Transitional,
        Some("ML-DSA or hash-based signatures"),
        "Ed25519 is not post-quantum; Ethereum's roadmap replaces it with hash-based signatures.",
    ),
    (
        PrimitiveFamily::KemKex,
        "ECDH",
        Approval::Transitional,
        Some("ML-KEM"),
        "ECDH is not post-quantum.",
    ),
    (
        PrimitiveFamily::KemKex,
        "X25519",
        Approval::Transitional,
        Some("ML-KEM"),
        "X25519 is not post-quantum.",
    ),
];

const SHA_EXTRA: &[CatalogRec] = &[
    (
        PrimitiveFamily::Hash,
        "SHA-224",
        Approval::Approved,
        None,
        "SHA-224 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-512/224",
        Approval::Approved,
        None,
        "SHA-512/224 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-512/256",
        Approval::Approved,
        None,
        "SHA-512/256 is a NIST-approved hash function.",
    ),
    (
        PrimitiveFamily::Hash,
        "SHA-3-224",
        Approval::Approved,
        None,
        "SHA-3-224 is a NIST-approved hash function.",
    ),
];

const CIPHER_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Cipher,
        "DES",
        Approval::Forbidden,
        Some("AES-256-GCM"),
        "DES has an effective 56-bit key and is deprecated.",
    ),
    (
        PrimitiveFamily::Cipher,
        "3TDEA",
        Approval::Legacy,
        Some("AES-256-GCM"),
        "3TDEA has an effective 112-bit security level and is being phased out.",
    ),
    (
        PrimitiveFamily::Cipher,
        "RC4",
        Approval::Forbidden,
        Some("AES-256-GCM"),
        "RC4 is prohibited by RFC 7465.",
    ),
];

const AES_MODES_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Aead,
        "AES-128-GCM",
        Approval::Approved,
        None,
        "AES-128-GCM is an approved AEAD.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-256-GCM",
        Approval::Approved,
        None,
        "AES-256-GCM is an approved AEAD.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-128-CCM",
        Approval::Approved,
        None,
        "AES-128-CCM is an approved AEAD for constrained environments.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-256-CCM",
        Approval::Approved,
        None,
        "AES-256-CCM is an approved AEAD for constrained environments.",
    ),
    (
        PrimitiveFamily::Aead,
        "ChaCha20Poly1305",
        Approval::Approved,
        None,
        "ChaCha20-Poly1305 is an approved AEAD.",
    ),
];

const CBC_CTR_ECB: &[CatalogRec] = &[
    (
        PrimitiveFamily::Cipher,
        "AES-128-CBC",
        Approval::Legacy,
        Some("AES-256-GCM"),
        "AES-CBC provides confidentiality but no authentication; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-192-CBC",
        Approval::Legacy,
        Some("AES-256-GCM"),
        "AES-CBC provides confidentiality but no authentication; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-256-CBC",
        Approval::Legacy,
        Some("AES-256-GCM"),
        "AES-CBC provides confidentiality but no authentication; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-128-CTR",
        Approval::Transitional,
        Some("AES-256-GCM"),
        "AES-CTR requires careful nonce handling; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-192-CTR",
        Approval::Transitional,
        Some("AES-256-GCM"),
        "AES-CTR requires careful nonce handling; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-256-CTR",
        Approval::Transitional,
        Some("AES-256-GCM"),
        "AES-CTR requires careful nonce handling; prefer an AEAD.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-128-ECB",
        Approval::Forbidden,
        Some("AES-256-GCM"),
        "AES-ECB leaks plaintext patterns and should never be used.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-192-ECB",
        Approval::Forbidden,
        Some("AES-256-GCM"),
        "AES-ECB leaks plaintext patterns and should never be used.",
    ),
    (
        PrimitiveFamily::Cipher,
        "AES-256-ECB",
        Approval::Forbidden,
        Some("AES-256-GCM"),
        "AES-ECB leaks plaintext patterns and should never be used.",
    ),
];

const AES_192_MODES: &[CatalogRec] = &[
    (
        PrimitiveFamily::Aead,
        "AES-192-GCM",
        Approval::Approved,
        None,
        "AES-192-GCM is an approved AEAD.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-192-CCM",
        Approval::Approved,
        None,
        "AES-192-CCM is an approved AEAD for constrained environments.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-GCM-SIV",
        Approval::Approved,
        None,
        "AES-GCM-SIV is a nonce-misuse-resistant AEAD.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-KW",
        Approval::Approved,
        None,
        "AES-KW is a NIST-approved key-wrapping mode.",
    ),
    (
        PrimitiveFamily::Aead,
        "AES-TKW",
        Approval::Approved,
        None,
        "AES-TKW is a NIST-approved tweakable key-wrapping mode.",
    ),
];

const SIGNATURE_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Signature,
        "Ed25519",
        Approval::Approved,
        None,
        "Ed25519 is approved for digital signatures.",
    ),
    (
        PrimitiveFamily::Signature,
        "Ed448",
        Approval::Approved,
        None,
        "Ed448 is approved for digital signatures.",
    ),
    (
        PrimitiveFamily::Signature,
        "ECDSA",
        Approval::Approved,
        None,
        "ECDSA is approved on standard curves.",
    ),
    (
        PrimitiveFamily::Signature,
        "ECDSA P-256",
        Approval::Approved,
        None,
        "ECDSA on P-256 is approved.",
    ),
    (
        PrimitiveFamily::Signature,
        "ECDSA P-384",
        Approval::Approved,
        None,
        "ECDSA on P-384 is approved.",
    ),
];

const SIGNATURE_EXTRA: &[CatalogRec] = &[
    (
        PrimitiveFamily::Signature,
        "ECDSA P-521",
        Approval::Approved,
        None,
        "ECDSA on P-521 is approved.",
    ),
    (
        PrimitiveFamily::Signature,
        "RSA",
        Approval::Approved,
        None,
        "RSA is approved when used with at least 2048-bit keys and OAEP/PSS padding.",
    ),
    (
        PrimitiveFamily::Signature,
        "DSA",
        Approval::Transitional,
        Some("ECDSA or Ed25519"),
        "DSA is approved only with NIST-recommended parameter sizes; prefer ECDSA or Ed25519.",
    ),
];

const KEM_KEX_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::KemKex,
        "X25519",
        Approval::Approved,
        None,
        "X25519 is approved for key exchange.",
    ),
    (
        PrimitiveFamily::KemKex,
        "X448",
        Approval::Approved,
        None,
        "X448 is approved for key exchange.",
    ),
    (
        PrimitiveFamily::KemKex,
        "ECDH P-256",
        Approval::Approved,
        None,
        "ECDH on P-256 is approved.",
    ),
    (
        PrimitiveFamily::KemKex,
        "ECDH P-384",
        Approval::Approved,
        None,
        "ECDH on P-384 is approved.",
    ),
];

const KEM_KEX_EXTRA: &[CatalogRec] = &[
    (
        PrimitiveFamily::KemKex,
        "ECDH P-521",
        Approval::Approved,
        None,
        "ECDH on P-521 is approved.",
    ),
    (
        PrimitiveFamily::KemKex,
        "DH",
        Approval::Transitional,
        Some("ECDH or X25519"),
        "Finite-field DH is approved only with NIST-recommended safe-prime groups; prefer ECDH or X25519.",
    ),
];

const KDF_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Kdf,
        "HKDF",
        Approval::Approved,
        None,
        "HKDF is approved for key derivation.",
    ),
    (
        PrimitiveFamily::Kdf,
        "PBKDF2",
        Approval::Transitional,
        Some("Argon2id"),
        "PBKDF2 is acceptable with high iteration counts, but memory-hard KDFs are preferred.",
    ),
    (
        PrimitiveFamily::Kdf,
        "Argon2",
        Approval::Approved,
        None,
        "Argon2 (prefer Argon2id) is a recommended memory-hard KDF.",
    ),
    (
        PrimitiveFamily::Kdf,
        "scrypt",
        Approval::Approved,
        None,
        "scrypt is a memory-hard KDF.",
    ),
];

const RNG_COMMON: &[CatalogRec] = &[
    (
        PrimitiveFamily::Rng,
        "OsRng",
        Approval::Approved,
        None,
        "OsRng is suitable for cryptographic use.",
    ),
    (
        PrimitiveFamily::Rng,
        "ThreadRng",
        Approval::Forbidden,
        Some("OsRng"),
        "ThreadRng is not approved for key generation or other high-assurance uses.",
    ),
];

const MAC_COMMON: &[CatalogRec] = &[(
    PrimitiveFamily::Mac,
    "HMAC",
    Approval::Approved,
    None,
    "HMAC is approved for message authentication.",
)];

const MAC_EXTRA: &[CatalogRec] = &[
    (
        PrimitiveFamily::Mac,
        "KMAC128",
        Approval::Approved,
        None,
        "KMAC128 is a NIST-approved Keccak-based MAC.",
    ),
    (
        PrimitiveFamily::Mac,
        "KMAC256",
        Approval::Approved,
        None,
        "KMAC256 is a NIST-approved Keccak-based MAC.",
    ),
    (
        PrimitiveFamily::Mac,
        "CMAC",
        Approval::Approved,
        None,
        "CMAC is a NIST-approved block-cipher-based MAC.",
    ),
    (
        PrimitiveFamily::Mac,
        "GMAC",
        Approval::Approved,
        None,
        "GMAC is a NIST-approved MAC based on GCM.",
    ),
    (
        PrimitiveFamily::Mac,
        "Poly1305",
        Approval::Approved,
        None,
        "Poly1305 is widely approved when used with ChaCha20.",
    ),
];

const PQC: &[CatalogRec] = &[
    (
        PrimitiveFamily::Signature,
        "ML-DSA",
        Approval::Approved,
        None,
        "ML-DSA is the NIST-approved post-quantum signature algorithm.",
    ),
    (
        PrimitiveFamily::KemKex,
        "ML-KEM",
        Approval::Approved,
        None,
        "ML-KEM is the NIST-approved post-quantum key-encapsulation mechanism.",
    ),
    (
        PrimitiveFamily::Signature,
        "SLH-DSA",
        Approval::Approved,
        None,
        "SLH-DSA is the NIST-approved hash-based post-quantum signature algorithm.",
    ),
    (
        PrimitiveFamily::Signature,
        "Dilithium",
        Approval::Transitional,
        Some("ML-DSA"),
        "Dilithium is the pre-standard name for ML-DSA (FIPS 204); migrate to ML-DSA.",
    ),
    (
        PrimitiveFamily::Signature,
        "SPHINCS+",
        Approval::Transitional,
        Some("SLH-DSA"),
        "SPHINCS+ is the pre-standard name for SLH-DSA (FIPS 205); migrate to SLH-DSA.",
    ),
    (
        PrimitiveFamily::Signature,
        "Falcon",
        Approval::Transitional,
        Some("ML-DSA or SLH-DSA"),
        "Falcon is selected for FIPS 206 but not yet standardized; prefer ML-DSA or SLH-DSA unless compact signatures are required.",
    ),
    (
        PrimitiveFamily::Signature,
        "XMSS",
        Approval::Approved,
        None,
        "XMSS is approved by NIST SP 800-208; stateful signing requires strict one-time key state management.",
    ),
    (
        PrimitiveFamily::Signature,
        "LMS",
        Approval::Approved,
        None,
        "LMS is approved by NIST SP 800-208; stateful signing requires strict one-time key state management.",
    ),
    (
        PrimitiveFamily::KemKex,
        "Kyber",
        Approval::Transitional,
        Some("ML-KEM"),
        "Kyber is the pre-standard name for ML-KEM (FIPS 203); migrate to ML-KEM.",
    ),
    (
        PrimitiveFamily::KemKex,
        "HQC",
        Approval::Transitional,
        Some("ML-KEM"),
        "HQC was selected by NIST for standardization in 2025; draft FIPS is pending, so prefer ML-KEM unless code-based diversity is required.",
    ),
    (
        PrimitiveFamily::KemKex,
        "Classic McEliece",
        Approval::Transitional,
        Some("ML-KEM"),
        "Classic McEliece is a NIST Round 4 finalist that was not selected for standardization; prefer ML-KEM unless conservative code-based security is required.",
    ),
    (
        PrimitiveFamily::KemKex,
        "BIKE",
        Approval::Transitional,
        Some("ML-KEM"),
        "BIKE is a NIST Round 4 finalist that was not selected for standardization; prefer ML-KEM.",
    ),
    (
        PrimitiveFamily::KemKex,
        "NTRU",
        Approval::Transitional,
        Some("ML-KEM"),
        "NTRU is a NIST Round 3 finalist that was not selected for standardization; prefer ML-KEM.",
    ),
    (
        PrimitiveFamily::KemKex,
        "NTRU Prime",
        Approval::Transitional,
        Some("ML-KEM"),
        "NTRU Prime is a lattice KEM candidate that was not selected for standardization; prefer ML-KEM.",
    ),
    (
        PrimitiveFamily::KemKex,
        "FrodoKEM",
        Approval::Transitional,
        Some("ML-KEM"),
        "FrodoKEM is a conservative lattice KEM candidate that was not selected for standardization; prefer ML-KEM.",
    ),
    (
        PrimitiveFamily::KemKex,
        "SIKE",
        Approval::Forbidden,
        Some("ML-KEM"),
        "SIKE/SIDH was broken by a classical attack in 2022 and must not be used; migrate to ML-KEM.",
    ),
    (
        PrimitiveFamily::Signature,
        "Rainbow",
        Approval::Forbidden,
        Some("ML-DSA or SLH-DSA"),
        "Rainbow was broken by classical attacks and discarded from NIST PQC standardization; use ML-DSA or SLH-DSA.",
    ),
    (
        PrimitiveFamily::Signature,
        "GeMSS",
        Approval::Forbidden,
        Some("ML-DSA or SLH-DSA"),
        "GeMSS was discarded after improved classical attacks; use ML-DSA or SLH-DSA.",
    ),
    (
        PrimitiveFamily::Signature,
        "Picnic",
        Approval::Transitional,
        Some("ML-DSA or SLH-DSA"),
        "Picnic is a NIST candidate that was not selected for standardization; prefer ML-DSA or SLH-DSA.",
    ),
];

const SECP256K1_BLS: &[CatalogRec] = &[(
    PrimitiveFamily::Signature,
    "secp256k1",
    Approval::Transitional,
    Some("ECDSA P-256/P-384 or ML-DSA"),
    "secp256k1 is not a NIST/BSI curve; use only for protocol compatibility.",
)];

fn nist_sp_800_131a() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("nist-sp-800-131a", &recs)
}

fn bsi() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("bsi", &recs)
}

fn cnsa_2_0() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    // CNSA 2.0 overrides: only AES-256-GCM, SHA-384/512, ML-DSA, ML-KEM, ECDSA/ECDH P-384 transitional.
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Hash,
            "MD5",
            Approval::Forbidden,
            Some("SHA-384"),
            "MD5 is not permitted under CNSA 2.0.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-1",
            Approval::Forbidden,
            Some("SHA-384"),
            "SHA-1 is not permitted under CNSA 2.0.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-224",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-256",
            Approval::Transitional,
            Some("SHA-384"),
            "CNSA 2.0 prefers SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-384",
            Approval::Approved,
            None,
            "SHA-384 is a CNSA 2.0 approved hash.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-512",
            Approval::Approved,
            None,
            "SHA-512 is a CNSA 2.0 approved hash.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-512/224",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-512/256",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-224",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-256",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-384",
            Approval::Transitional,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-512",
            Approval::Transitional,
            Some("SHA-512"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHAKE128",
            Approval::Forbidden,
            Some("SHAKE256"),
            "CNSA 2.0 prefers SHA-512 or SHAKE256 for XOF output.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHAKE256",
            Approval::Transitional,
            Some("SHA-512"),
            "CNSA 2.0 prefers SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE2b",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE2s",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE3",
            Approval::Forbidden,
            Some("SHA-384"),
            "CNSA 2.0 specifies SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-128-GCM",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-192-GCM",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-256-GCM",
            Approval::Approved,
            None,
            "AES-256-GCM is the CNSA 2.0 approved AEAD.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-128-CCM",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-192-CCM",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-256-CCM",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-GCM-SIV",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 specifies AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-KW",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 specifies AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-TKW",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 specifies AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Aead,
            "ChaCha20Poly1305",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 specifies AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-CBC",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-192-CBC",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CBC",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-CTR",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-192-CTR",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CTR",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-192-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Signature,
            "Ed25519",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "Ed448",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-256",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-384",
            Approval::Transitional,
            Some("ML-DSA"),
            "CNSA 2.0 accepts ECDSA P-384 during transition, but prefers ML-DSA.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-521",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "RSA",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "DSA",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "secp256k1",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::Signature,
            "BLS12-381",
            Approval::Forbidden,
            Some("ML-DSA"),
            "CNSA 2.0 requires ML-DSA for signatures.",
        ),
        (
            PrimitiveFamily::KemKex,
            "X25519",
            Approval::Forbidden,
            Some("ML-KEM"),
            "CNSA 2.0 requires ML-KEM for key establishment.",
        ),
        (
            PrimitiveFamily::KemKex,
            "X448",
            Approval::Forbidden,
            Some("ML-KEM"),
            "CNSA 2.0 requires ML-KEM for key establishment.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-256",
            Approval::Forbidden,
            Some("ML-KEM"),
            "CNSA 2.0 requires ML-KEM for key establishment.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-384",
            Approval::Transitional,
            Some("ML-KEM"),
            "CNSA 2.0 accepts ECDH P-384 during transition, but prefers ML-KEM.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-521",
            Approval::Forbidden,
            Some("ML-KEM"),
            "CNSA 2.0 requires ML-KEM for key establishment.",
        ),
        (
            PrimitiveFamily::KemKex,
            "DH",
            Approval::Forbidden,
            Some("ML-KEM"),
            "CNSA 2.0 requires ML-KEM for key establishment.",
        ),
        (
            PrimitiveFamily::Mac,
            "KMAC128",
            Approval::Forbidden,
            Some("KMAC256"),
            "CNSA 2.0 prefers KMAC256 or HMAC-SHA-512.",
        ),
        (
            PrimitiveFamily::Mac,
            "CMAC",
            Approval::Forbidden,
            Some("KMAC256"),
            "CNSA 2.0 prefers KMAC256 or HMAC-SHA-512.",
        ),
        (
            PrimitiveFamily::Mac,
            "GMAC",
            Approval::Forbidden,
            Some("KMAC256"),
            "CNSA 2.0 prefers KMAC256 or HMAC-SHA-512.",
        ),
        (
            PrimitiveFamily::Mac,
            "Poly1305",
            Approval::Forbidden,
            Some("KMAC256"),
            "CNSA 2.0 prefers KMAC256 or HMAC-SHA-512.",
        ),
    ]);
    build_catalog("cnsa-2.0", &recs)
}

fn anssi() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("anssi", &recs)
}

fn sogis() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("sogis", &recs)
}

fn pci_dss_v4() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Cipher,
            "AES-128-CBC",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CBC is allowed by PCI DSS but an AEAD is preferred.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CBC",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CBC is allowed by PCI DSS but an AEAD is preferred.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-CTR",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CTR is allowed by PCI DSS but an AEAD is preferred.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CTR",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CTR is allowed by PCI DSS but an AEAD is preferred.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "AES-ECB is not allowed by PCI DSS.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "AES-ECB is not allowed by PCI DSS.",
        ),
    ]);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("pci-dss-v4", &recs)
}

fn enisa_2024() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(CBC_CTR_ECB);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Signature,
            "secp256k1",
            Approval::Transitional,
            Some("ECDSA P-256/P-384 or ML-DSA"),
            "secp256k1 is acceptable for blockchain interoperability; plan PQC migration.",
        ),
        (
            PrimitiveFamily::Signature,
            "BLS12-381",
            Approval::Approved,
            None,
            "BLS12-381 is approved for pairing-based signatures in ENISA 2024 guidance.",
        ),
    ]);
    build_catalog("enisa-2024", &recs)
}

fn mozilla_modern() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(BLAKE_FAMILY);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(AES_192_MODES);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Cipher,
            "AES-128-CBC",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids CBC mode.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CBC",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids CBC mode.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-CTR",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids non-authenticated modes.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CTR",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids non-authenticated modes.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids ECB mode.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Mozilla modern configuration forbids ECB mode.",
        ),
    ]);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(SECP256K1_BLS);
    build_catalog("mozilla-modern", &recs)
}

fn asd() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Hash,
            "MD5",
            Approval::Forbidden,
            Some("SHA-384"),
            "MD5 is not approved under ASD ISM.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-1",
            Approval::Forbidden,
            Some("SHA-384"),
            "SHA-1 is not approved under ASD ISM.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-224",
            Approval::Transitional,
            Some("SHA-384"),
            "SHA-224 will not be approved beyond 2030.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-256",
            Approval::Transitional,
            Some("SHA-384"),
            "SHA-256 will not be approved beyond 2030; prefer SHA-384 or SHA-512.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-384",
            Approval::Approved,
            None,
            "SHA-384 is an ASD-approved SHA-2 algorithm.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-512",
            Approval::Approved,
            None,
            "SHA-512 is an ASD-approved SHA-2 algorithm.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-256",
            Approval::Transitional,
            Some("SHA-384"),
            "SHA-3 is only approved within internal ML-DSA/ML-KEM steps.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-384",
            Approval::Transitional,
            Some("SHA-384"),
            "SHA-3 is only approved within internal ML-DSA/ML-KEM steps.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHA-3-512",
            Approval::Transitional,
            Some("SHA-512"),
            "SHA-3 is only approved within internal ML-DSA/ML-KEM steps.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHAKE128",
            Approval::Transitional,
            Some("SHAKE256"),
            "SHAKE128 is only approved within internal ML-DSA/ML-KEM steps.",
        ),
        (
            PrimitiveFamily::Hash,
            "SHAKE256",
            Approval::Transitional,
            Some("SHA-512"),
            "SHAKE256 is only approved within internal ML-DSA/ML-KEM steps.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE2b",
            Approval::Transitional,
            Some("SHA-384"),
            "BLAKE2b is not in the ASD-approved list; use SHA-384/SHA-512 for ASD compliance.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE2s",
            Approval::Transitional,
            Some("SHA-384"),
            "BLAKE2s is not in the ASD-approved list; use SHA-384/SHA-512 for ASD compliance.",
        ),
        (
            PrimitiveFamily::Hash,
            "BLAKE3",
            Approval::Transitional,
            Some("SHA-384"),
            "BLAKE3 is not in the ASD-approved list; use SHA-384/SHA-512 for ASD compliance.",
        ),
    ]);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Aead,
            "AES-128-GCM",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-128 will not be approved beyond 2030; prefer AES-256.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-192-GCM",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-192 will not be approved beyond 2030; prefer AES-256.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-256-GCM",
            Approval::Approved,
            None,
            "AES-256-GCM is the preferred ASD AEAD.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-128-CCM",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-128 will not be approved beyond 2030; prefer AES-256.",
        ),
        (
            PrimitiveFamily::Aead,
            "AES-256-CCM",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "CCM is approved but AES-256-GCM is preferred.",
        ),
        (
            PrimitiveFamily::Aead,
            "ChaCha20Poly1305",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "Only AES is approved for symmetric cryptography under ASD ISM.",
        ),
    ]);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Cipher,
            "AES-128-CBC",
            Approval::Legacy,
            Some("AES-256-GCM"),
            "AES-CBC lacks authentication; prefer AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CBC",
            Approval::Legacy,
            Some("AES-256-GCM"),
            "AES-CBC lacks authentication; prefer AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-CTR",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CTR requires careful nonce handling; prefer AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-CTR",
            Approval::Transitional,
            Some("AES-256-GCM"),
            "AES-CTR requires careful nonce handling; prefer AES-256-GCM.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-128-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "ECB leaks plaintext patterns and is not approved.",
        ),
        (
            PrimitiveFamily::Cipher,
            "AES-256-ECB",
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "ECB leaks plaintext patterns and is not approved.",
        ),
    ]);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::Signature,
            "Ed25519",
            Approval::Transitional,
            Some("ML-DSA"),
            "Ed25519 is not an ASD-listed algorithm; prefer ECDSA P-384 or ML-DSA.",
        ),
        (
            PrimitiveFamily::Signature,
            "Ed448",
            Approval::Transitional,
            Some("ML-DSA"),
            "Ed448 is not an ASD-listed algorithm; prefer ECDSA P-384 or ML-DSA.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA",
            Approval::Transitional,
            Some("ECDSA P-384"),
            "Use ECDSA with an ASD-approved curve and key size.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-256",
            Approval::Transitional,
            Some("ECDSA P-384"),
            "ECDSA P-256 will not be approved beyond 2030; prefer P-384.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-384",
            Approval::Approved,
            None,
            "ECDSA P-384 is the preferred ASD curve.",
        ),
        (
            PrimitiveFamily::Signature,
            "ECDSA P-521",
            Approval::Approved,
            None,
            "ECDSA P-521 is approved, but P-384 is preferred for interoperability.",
        ),
        (
            PrimitiveFamily::Signature,
            "secp256k1",
            Approval::Transitional,
            Some("ECDSA P-384 or ML-DSA"),
            "secp256k1 is not a NIST curve approved by ASD.",
        ),
        (
            PrimitiveFamily::Signature,
            "BLS12-381",
            Approval::Transitional,
            Some("ML-DSA"),
            "BLS12-381 is not listed in ASD ISM; plan PQC migration.",
        ),
        (
            PrimitiveFamily::Signature,
            "ML-DSA",
            Approval::Approved,
            None,
            "ML-DSA is an ASD-approved post-quantum signature algorithm.",
        ),
        (
            PrimitiveFamily::Signature,
            "RSA",
            Approval::Transitional,
            Some("ML-DSA"),
            "RSA will not be approved beyond 2030; prefer ML-DSA.",
        ),
    ]);
    recs.extend_from_slice(&[
        (
            PrimitiveFamily::KemKex,
            "X25519",
            Approval::Transitional,
            Some("ECDH P-384 or ML-KEM"),
            "X25519 is not an ASD-listed curve.",
        ),
        (
            PrimitiveFamily::KemKex,
            "X448",
            Approval::Transitional,
            Some("ECDH P-384 or ML-KEM"),
            "X448 is not an ASD-listed curve.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-256",
            Approval::Transitional,
            Some("ECDH P-384"),
            "ECDH P-256 will not be approved beyond 2030; prefer P-384.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-384",
            Approval::Approved,
            None,
            "ECDH P-384 is the preferred ASD key-agreement curve.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ECDH P-521",
            Approval::Approved,
            None,
            "ECDH P-521 is approved, but P-384 is preferred for interoperability.",
        ),
        (
            PrimitiveFamily::KemKex,
            "ML-KEM",
            Approval::Approved,
            None,
            "ML-KEM is an ASD-approved post-quantum KEM.",
        ),
        (
            PrimitiveFamily::KemKex,
            "DH",
            Approval::Transitional,
            Some("ECDH P-384 or ML-KEM"),
            "Finite-field DH will not be approved beyond 2030; prefer ECDH P-384 or ML-KEM.",
        ),
    ]);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    build_catalog("asd", &recs)
}

fn ethereum_pqc() -> Catalog {
    let mut recs: Vec<CatalogRec> = Vec::new();
    recs.extend_from_slice(HASH_COMMON);
    recs.extend_from_slice(SHA_EXTRA);
    recs.extend_from_slice(SHA3_SHAKE);
    recs.extend_from_slice(KECCAK);
    recs.extend_from_slice(ETHEREUM_PQC_OVERRIDES);
    recs.extend_from_slice(CIPHER_COMMON);
    recs.extend_from_slice(AES_MODES_COMMON);
    recs.extend_from_slice(SIGNATURE_COMMON);
    recs.extend_from_slice(SIGNATURE_EXTRA);
    recs.extend_from_slice(KEM_KEX_COMMON);
    recs.extend_from_slice(KEM_KEX_EXTRA);
    recs.extend_from_slice(PQC);
    recs.extend_from_slice(ETHEREUM_PQC_OVERRIDES);
    recs.extend_from_slice(KDF_COMMON);
    recs.extend_from_slice(RNG_COMMON);
    recs.extend_from_slice(MAC_COMMON);
    recs.extend_from_slice(MAC_EXTRA);
    build_catalog("ethereum-pqc", &recs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_forbids_md5_and_sha1() {
        let catalog = Catalog::builtin("nist-sp-800-131a").unwrap();
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "MD5").approval,
            Approval::Forbidden
        );
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-1").approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn nist_approves_sha256_and_aes256_gcm() {
        let catalog = Catalog::builtin("nist-sp-800-131a").unwrap();
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-256").approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Aead, "AES-256-GCM")
                .approval,
            Approval::Approved
        );
    }

    #[test]
    fn cnsa_prefers_sha384_over_sha256() {
        let catalog = Catalog::builtin("cnsa-2.0").unwrap();
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-256").approval,
            Approval::Transitional
        );
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-384").approval,
            Approval::Approved
        );
    }

    #[test]
    fn unknown_primitive_defaults_to_approved() {
        let catalog = Catalog::builtin("nist-sp-800-131a").unwrap();
        let rec = catalog.recommend(PrimitiveFamily::Hash, "FancyHash-9000");
        assert_eq!(rec.approval, Approval::Approved);
        assert!(rec.replacement.is_none());
    }

    #[test]
    fn recommend_matches_names_case_insensitively() {
        let toml = r#"
authority = "acme-corp"

[[recommendations]]
family = "signature"
name = "Secp256k1"
approval = "forbidden"
note = "Transition to PQC signatures."
"#;
        let catalog = Catalog::from_toml(toml).unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "secp256k1")
                .approval,
            Approval::Forbidden
        );
        let nist = Catalog::builtin("nist-sp-800-131a").unwrap();
        assert_eq!(
            nist.recommend(PrimitiveFamily::Hash, "md5").approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn load_defaults_to_nist() {
        let catalog = Catalog::load(None, None).unwrap();
        assert_eq!(catalog.authority, "nist-sp-800-131a");
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "MD5").approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn load_unknown_authority_fails() {
        assert!(Catalog::load(Some("no-such-body"), None).is_err());
    }

    #[test]
    fn load_custom_catalog_from_toml() {
        let toml = r#"
authority = "acme-corp"

[[recommendations]]
family = "hash"
name = "SuperHash"
approval = "forbidden"
replacement = "SHA-384"
note = "do not use"
"#;
        let catalog = Catalog::from_toml(toml).unwrap();
        assert_eq!(catalog.authority, "acme-corp");
        let rec = catalog.recommend(PrimitiveFamily::Hash, "SuperHash");
        assert_eq!(rec.approval, Approval::Forbidden);
        assert_eq!(rec.replacement.as_deref(), Some("SHA-384"));
    }

    #[test]
    fn all_built_in_authorities_load() {
        for authority in BUILT_IN_AUTHORITIES {
            let catalog = Catalog::builtin(authority).unwrap();
            assert_eq!(&catalog.authority, *authority);
        }
    }

    #[test]
    fn cnsa_forbids_ed25519() {
        let catalog = Catalog::builtin("cnsa-2.0").unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "Ed25519")
                .approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn mozilla_modern_forbids_aes_cbc() {
        let catalog = Catalog::builtin("mozilla-modern").unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Cipher, "AES-256-CBC")
                .approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn asd_prefers_sha384_and_aes256_gcm() {
        let catalog = Catalog::builtin("asd").unwrap();
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-256").approval,
            Approval::Transitional
        );
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-384").approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Aead, "AES-256-GCM")
                .approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Aead, "ChaCha20Poly1305")
                .approval,
            Approval::Forbidden
        );
    }

    #[test]
    fn asd_approves_pqc_and_p384() {
        let catalog = Catalog::builtin("asd").unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "ML-DSA")
                .approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::KemKex, "ML-KEM")
                .approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "ECDSA P-384")
                .approval,
            Approval::Approved
        );
    }

    #[test]
    fn ethereum_pqc_approves_keccak256_and_marks_sha2_transitional() {
        let catalog = Catalog::builtin("ethereum-pqc").unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Hash, "Keccak-256")
                .approval,
            Approval::Approved
        );
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "SHA-256").approval,
            Approval::Transitional
        );
        assert_eq!(
            catalog.recommend(PrimitiveFamily::Hash, "BLAKE3").approval,
            Approval::Transitional
        );
    }

    #[test]
    fn ethereum_pqc_marks_classical_signature_and_kem_transitional() {
        let catalog = Catalog::builtin("ethereum-pqc").unwrap();
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "ECDSA")
                .approval,
            Approval::Transitional
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::KemKex, "X25519")
                .approval,
            Approval::Transitional
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::Signature, "ML-DSA")
                .approval,
            Approval::Approved
        );
        assert_eq!(
            catalog
                .recommend(PrimitiveFamily::KemKex, "ML-KEM")
                .approval,
            Approval::Approved
        );
    }
}
