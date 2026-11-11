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
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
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
pub const BUILT_IN_AUTHORITIES: &[&str] = &["nist-sp-800-131a", "bsi", "cnsa-2.0"];

/// Human-readable descriptions of built-in authorities.
pub const BUILT_IN_DESCRIPTIONS: &[(&str, &str)] = &[
    ("nist-sp-800-131a", "NIST SP 800-131A Rev. 2 (default)"),
    ("bsi", "BSI technical guidelines (TR-02102)"),
    ("cnsa-2.0", "NSA CNSA 2.0 suite"),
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

fn nist_sp_800_131a() -> Catalog {
    let mut recs: HashMap<(PrimitiveFamily, String), Recommendation> = HashMap::new();

    recs.insert(
        (PrimitiveFamily::Hash, "MD5".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-256"),
            "MD5 is disallowed under NIST SP 800-131A.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-1".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-256"),
            "SHA-1 is disallowed for digital signature generation under NIST SP 800-131A.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-256".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-256 is approved by NIST."),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-384".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-384 is approved by NIST."),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-512".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-512 is approved by NIST."),
    );

    recs.insert(
        (PrimitiveFamily::Cipher, "DES".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "DES is deprecated and disallowed by NIST.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Cipher, "RC4".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "RC4 is prohibited by RFC 7465 and NIST.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Aead, "AES-128-GCM".to_string()),
        Recommendation::new(Approval::Approved, None, "AES-128-GCM is approved by NIST."),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "AES-256-GCM".to_string()),
        Recommendation::new(Approval::Approved, None, "AES-256-GCM is approved by NIST."),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "ChaCha20Poly1305".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "ChaCha20-Poly1305 is approved for TLS and general use by NIST.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Signature, "Ed25519".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "Ed25519 is approved in FIPS 186-5.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Signature, "ECDSA".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "ECDSA is approved on NIST curves.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::KemKex, "X25519".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "X25519 is approved in NIST SP 800-186.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::KemKex, "X448".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "X448 is approved in NIST SP 800-186.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Kdf, "HKDF".to_string()),
        Recommendation::new(Approval::Approved, None, "HKDF is approved by NIST."),
    );
    recs.insert(
        (PrimitiveFamily::Kdf, "PBKDF2".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("Argon2"),
            "PBKDF2 is acceptable but memory-hard KDFs are preferred.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Kdf, "Argon2".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "Argon2 is a recommended memory-hard KDF.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Kdf, "scrypt".to_string()),
        Recommendation::new(Approval::Approved, None, "scrypt is a memory-hard KDF."),
    );

    recs.insert(
        (PrimitiveFamily::Rng, "OsRng".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "OsRng is suitable for cryptographic use.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Rng, "ThreadRng".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("OsRng"),
            "ThreadRng is not approved for key generation or other high-assurance uses.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Mac, "HMAC".to_string()),
        Recommendation::new(Approval::Approved, None, "HMAC is approved by NIST."),
    );

    Catalog {
        authority: "nist-sp-800-131a".to_string(),
        recommendations: recs,
    }
}

fn bsi() -> Catalog {
    let mut recs: HashMap<(PrimitiveFamily, String), Recommendation> = HashMap::new();

    recs.insert(
        (PrimitiveFamily::Hash, "MD5".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-256"),
            "MD5 is not permitted by BSI.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-1".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-256"),
            "SHA-1 is not permitted by BSI.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-256".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-256 is approved by BSI."),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-384".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-384 is approved by BSI."),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-512".to_string()),
        Recommendation::new(Approval::Approved, None, "SHA-512 is approved by BSI."),
    );

    recs.insert(
        (PrimitiveFamily::Cipher, "DES".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "DES is not permitted by BSI.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Cipher, "RC4".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "RC4 is not permitted by BSI.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Aead, "AES-128-GCM".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "AES-128-GCM is approved by BSI for most use cases.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "AES-256-GCM".to_string()),
        Recommendation::new(Approval::Approved, None, "AES-256-GCM is approved by BSI."),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "ChaCha20Poly1305".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "ChaCha20-Poly1305 is approved by BSI.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Signature, "Ed25519".to_string()),
        Recommendation::new(Approval::Approved, None, "Ed25519 is approved by BSI."),
    );
    recs.insert(
        (PrimitiveFamily::Signature, "ECDSA".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "ECDSA on approved curves is permitted by BSI.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::KemKex, "X25519".to_string()),
        Recommendation::new(Approval::Approved, None, "X25519 is approved by BSI."),
    );
    recs.insert(
        (PrimitiveFamily::KemKex, "X448".to_string()),
        Recommendation::new(Approval::Approved, None, "X448 is approved by BSI."),
    );

    recs.insert(
        (PrimitiveFamily::Rng, "OsRng".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "OsRng is suitable for cryptographic use.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Rng, "ThreadRng".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("OsRng"),
            "ThreadRng is not suitable for key generation under BSI guidance.",
        ),
    );

    Catalog {
        authority: "bsi".to_string(),
        recommendations: recs,
    }
}

fn cnsa_2_0() -> Catalog {
    let mut recs: HashMap<(PrimitiveFamily, String), Recommendation> = HashMap::new();

    recs.insert(
        (PrimitiveFamily::Hash, "MD5".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-384"),
            "MD5 is not permitted under CNSA 2.0.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-1".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("SHA-384"),
            "SHA-1 is not permitted under CNSA 2.0.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-256".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("SHA-384"),
            "CNSA 2.0 prefers SHA-384 or SHA-512.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-384".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "SHA-384 is a CNSA 2.0 approved hash.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Hash, "SHA-512".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "SHA-512 is a CNSA 2.0 approved hash.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Cipher, "DES".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "DES is not permitted under CNSA 2.0.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Cipher, "RC4".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("AES-256-GCM"),
            "RC4 is not permitted under CNSA 2.0.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Aead, "AES-128-GCM".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("AES-256-GCM"),
            "CNSA 2.0 requires AES-256.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "AES-256-GCM".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "AES-256-GCM is the CNSA 2.0 approved AEAD.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Aead, "ChaCha20Poly1305".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("AES-256-GCM"),
            "CNSA 2.0 specifies AES-256-GCM.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Signature, "Ed25519".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("ECDSA P-384 or ML-DSA"),
            "CNSA 2.0 prefers ECDSA P-384 or the NIST PQC signature standard ML-DSA.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Signature, "ECDSA".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("ECDSA P-384 or ML-DSA"),
            "CNSA 2.0 requires P-384 or ML-DSA.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::KemKex, "X25519".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("ECDH P-384 or ML-KEM"),
            "CNSA 2.0 prefers ECDH P-384 or the NIST PQC KEM ML-KEM.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::KemKex, "X448".to_string()),
        Recommendation::new(
            Approval::Transitional,
            Some("ECDH P-384 or ML-KEM"),
            "CNSA 2.0 prefers ECDH P-384 or ML-KEM.",
        ),
    );

    recs.insert(
        (PrimitiveFamily::Rng, "OsRng".to_string()),
        Recommendation::new(
            Approval::Approved,
            None,
            "OsRng is suitable for cryptographic use.",
        ),
    );
    recs.insert(
        (PrimitiveFamily::Rng, "ThreadRng".to_string()),
        Recommendation::new(
            Approval::Forbidden,
            Some("OsRng"),
            "ThreadRng is not permitted for key generation under CNSA 2.0.",
        ),
    );

    Catalog {
        authority: "cnsa-2.0".to_string(),
        recommendations: recs,
    }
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
}
