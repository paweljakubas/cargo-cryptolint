use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Location};
use crate::recommendations::{Approval, Catalog};

/// High-level category of a cryptographic primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimitiveFamily {
    Hash,
    Cipher,
    Aead,
    Signature,
    KemKex,
    Kdf,
    Rng,
    Mac,
}

impl std::fmt::Display for PrimitiveFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Hash => "hash",
            Self::Cipher => "cipher",
            Self::Aead => "aead",
            Self::Signature => "signature",
            Self::KemKex => "kem/kex",
            Self::Kdf => "kdf",
            Self::Rng => "rng",
            Self::Mac => "mac",
        };
        f.write_str(label)
    }
}

/// Quantum-safety classification for a primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumSafety {
    QuantumSafe,
    QuantumVulnerable,
    Unknown,
}

impl std::fmt::Display for QuantumSafety {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::QuantumSafe => "quantum-safe",
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::Unknown => "unknown",
        };
        f.write_str(label)
    }
}

/// A single detected cryptographic primitive usage.
#[derive(Clone, Debug, Serialize)]
pub struct InventoryItem {
    pub family: PrimitiveFamily,
    pub name: &'static str,
    pub matched_path: String,
    pub location: Location,
    pub confidence: Confidence,
    pub quantum_safety: QuantumSafety,
    pub approval: Approval,
    pub replacement: Option<String>,
    pub note: String,
}

struct CatalogEntry {
    family: PrimitiveFamily,
    name: &'static str,
    markers: &'static [&'static str],
}

/// Static catalog of primitives we can positively identify from source text.
///
/// Markers are matched against the segments of a call path (e.g. `Sha256::digest`
/// or `sha2::Sha256::new`). A marker is considered a match when it appears as a
/// whole path segment, case-sensitive.
const CATALOG: &[CatalogEntry] = &[
    // Hashes
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "MD5",
        markers: &["Md5", "md5"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-1",
        markers: &["Sha1", "sha1"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-256",
        markers: &["Sha256", "sha256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-384",
        markers: &["Sha384", "sha384"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-512",
        markers: &["Sha512", "sha512"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-224",
        markers: &["Sha224", "sha224"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-512/224",
        markers: &["Sha512_224", "sha512_224"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-512/256",
        markers: &["Sha512_256", "sha512_256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-3-224",
        markers: &["Sha3_224", "sha3_224"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-3-256",
        markers: &["Sha3_256", "sha3_256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-3-384",
        markers: &["Sha3_384", "sha3_384"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHA-3-512",
        markers: &["Sha3_512", "sha3_512"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHAKE128",
        markers: &["Shake128", "shake128"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "SHAKE256",
        markers: &["Shake256", "shake256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "BLAKE2b",
        markers: &["Blake2b", "blake2b"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "BLAKE2s",
        markers: &["Blake2s", "blake2s"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "BLAKE3",
        markers: &["Blake3", "blake3"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Hash,
        name: "Keccak-256",
        markers: &["Keccak256", "keccak256"],
    },
    // Authenticated encryption
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-128-GCM",
        markers: &["Aes128Gcm", "aes_128_gcm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-256-GCM",
        markers: &["Aes256Gcm", "aes_256_gcm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-192-GCM",
        markers: &["Aes192Gcm", "aes_192_gcm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-192-CCM",
        markers: &["Aes192Ccm", "aes_192_ccm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-128-CCM",
        markers: &["Aes128Ccm", "aes_128_ccm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-256-CCM",
        markers: &["Aes256Ccm", "aes_256_ccm"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-GCM-SIV",
        markers: &["AesGcmSiv", "aes_gcm_siv", "Aes128GcmSiv", "Aes256GcmSiv"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-KW",
        markers: &["AesKw", "aes_kw", "Aes128Kw", "Aes192Kw", "Aes256Kw"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "AES-TKW",
        markers: &["AesTkw", "aes_tkw"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Aead,
        name: "ChaCha20Poly1305",
        markers: &["ChaCha20Poly1305", "chacha20poly1305"],
    },
    // Unauthenticated block-cipher modes
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "DES",
        markers: &["Des", "des"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "3TDEA",
        markers: &["TripleDes", "triple_des", "Tdes", "tdes", "Tdea", "tdea"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "RC4",
        markers: &["Rc4", "rc4"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-128-CBC",
        markers: &["Aes128Cbc", "aes_128_cbc"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-192-CBC",
        markers: &["Aes192Cbc", "aes_192_cbc"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-256-CBC",
        markers: &["Aes256Cbc", "aes_256_cbc"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-128-CTR",
        markers: &["Aes128Ctr", "aes_128_ctr"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-192-CTR",
        markers: &["Aes192Ctr", "aes_192_ctr"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-256-CTR",
        markers: &["Aes256Ctr", "aes_256_ctr"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-128-ECB",
        markers: &["Aes128Ecb", "aes_128_ecb"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-192-ECB",
        markers: &["Aes192Ecb", "aes_192_ecb"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Cipher,
        name: "AES-256-ECB",
        markers: &["Aes256Ecb", "aes_256_ecb"],
    },
    // Signatures
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Ed25519",
        markers: &["Ed25519", "ed25519"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Ed448",
        markers: &["Ed448", "ed448"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "ECDSA",
        markers: &["Ecdsa", "ecdsa"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "ECDSA P-256",
        markers: &["P256", "p256", "NistP256", "nist_p256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "ECDSA P-384",
        markers: &["P384", "p384", "NistP384", "nist_p384"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "ECDSA P-521",
        markers: &["P521", "p521", "NistP521", "nist_p521"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "RSA",
        markers: &["Rsa", "rsa"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "DSA",
        markers: &["Dsa", "dsa"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "secp256k1",
        markers: &["Secp256k1", "secp256k1", "K256", "k256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "BLS12-381",
        markers: &["Bls12_381", "bls12_381", "Bls12381", "bls12381"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "ML-DSA",
        markers: &["MlDsa", "ml_dsa", "MlDsa44", "MlDsa65", "MlDsa87"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Dilithium",
        markers: &[
            "Dilithium",
            "dilithium",
            "CrystalsDilithium",
            "crystals_dilithium",
        ],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Falcon",
        markers: &["Falcon", "falcon"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "SLH-DSA",
        markers: &["SlhDsa", "slh_dsa", "SlhDsaSha2", "slhdsa"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "SPHINCS+",
        markers: &["Sphincs", "sphincs", "SphincsPlus", "sphincs_plus"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "XMSS",
        markers: &["Xmss", "xmss"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "LMS",
        markers: &["Lms", "lms", "Hss", "hss"],
    },
    // Key encapsulation / key exchange
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "X25519",
        markers: &["X25519", "x25519"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "X448",
        markers: &["X448", "x448"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "ECDH P-256",
        markers: &["EcDhP256", "ecdh_p256", "P256", "p256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "ECDH P-384",
        markers: &["EcDhP384", "ecdh_p384", "P384", "p384"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "ECDH P-521",
        markers: &["EcDhP521", "ecdh_p521", "P521", "p521"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "DH",
        markers: &["DiffieHellman", "diffie_hellman", "Dh", "dh"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "ML-KEM",
        markers: &["MlKem", "ml_kem", "MlKem512", "MlKem768", "MlKem1024"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "Kyber",
        markers: &["Kyber", "kyber", "CrystalsKyber", "crystals_kyber"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "HQC",
        markers: &["Hqc", "hqc"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "Classic McEliece",
        markers: &[
            "McEliece",
            "mceliece",
            "ClassicMcEliece",
            "classic_mceliece",
            "Niederreiter",
            "niederreiter",
        ],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "BIKE",
        markers: &["Bike", "bike"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "NTRU Prime",
        markers: &["NtruPrime", "ntruprime", "Sntrup", "sntrup"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "NTRU",
        markers: &["Ntru", "ntru"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "FrodoKEM",
        markers: &["FrodoKem", "frodo_kem", "Frodokem", "frodokem"],
    },
    CatalogEntry {
        family: PrimitiveFamily::KemKex,
        name: "SIKE",
        markers: &["Sike", "sike", "Sidh", "sidh"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Rainbow",
        markers: &["Rainbow", "rainbow"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "GeMSS",
        markers: &["Gemss", "gemss", "GeMSS"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Signature,
        name: "Picnic",
        markers: &["Picnic", "picnic"],
    },
    // Key derivation
    CatalogEntry {
        family: PrimitiveFamily::Kdf,
        name: "HKDF",
        markers: &["Hkdf", "hkdf"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Kdf,
        name: "PBKDF2",
        markers: &["Pbkd", "pbkd", "pbkdf2"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Kdf,
        name: "Argon2",
        markers: &["Argon2", "argon2"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Kdf,
        name: "scrypt",
        markers: &["Scrypt", "scrypt"],
    },
    // Random number generation
    CatalogEntry {
        family: PrimitiveFamily::Rng,
        name: "OsRng",
        markers: &["OsRng", "os_rng"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Rng,
        name: "ThreadRng",
        markers: &["ThreadRng", "thread_rng"],
    },
    // Message authentication
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "HMAC",
        markers: &["Hmac", "hmac"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "KMAC128",
        markers: &["Kmac128", "kmac128"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "KMAC256",
        markers: &["Kmac256", "kmac256"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "CMAC",
        markers: &["Cmac", "cmac"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "GMAC",
        markers: &["Gmac", "gmac"],
    },
    CatalogEntry {
        family: PrimitiveFamily::Mac,
        name: "Poly1305",
        markers: &["Poly1305", "poly1305"],
    },
];

/// Try to identify a cryptographic primitive in `path`.
pub fn match_primitive(path: &syn::Path) -> Option<(PrimitiveFamily, &'static str)> {
    let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    for entry in CATALOG {
        for marker in entry.markers {
            if segments
                .iter()
                .any(|segment| segment_matches(segment, marker))
            {
                return Some((entry.family, entry.name));
            }
        }
    }
    None
}

/// Collect cryptographic primitives used in `context`, enriched with
/// recommendations from `catalog`.
pub fn collect(context: &FileContext<'_>, catalog: &Catalog) -> Vec<InventoryItem> {
    let mut visitor = InventoryVisitor {
        context,
        catalog,
        items: Vec::new(),
    };
    visitor.visit_file(context.ast);
    visitor.items
}

struct InventoryVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    catalog: &'a Catalog,
    items: Vec<InventoryItem>,
}

impl InventoryVisitor<'_, '_> {
    fn check_path(&mut self, path: &syn::Path, span: proc_macro2::Span) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();

        for entry in CATALOG {
            for marker in entry.markers {
                if segments
                    .iter()
                    .any(|segment| segment_matches(segment, marker))
                {
                    self.record(entry.family, entry.name, path, span);
                    return;
                }
            }
        }
    }

    fn record(
        &mut self,
        family: PrimitiveFamily,
        name: &'static str,
        path: &syn::Path,
        span: proc_macro2::Span,
    ) {
        let Some((location, _snippet)) =
            crate::span::location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let recommendation = self.catalog.recommend(family, name);

        self.items.push(InventoryItem {
            family,
            name,
            matched_path: path_to_string(path),
            location,
            confidence: Confidence::High,
            quantum_safety: quantum_safety(family, name),
            approval: recommendation.approval,
            replacement: recommendation.replacement,
            note: recommendation.note,
        });
    }
}

impl<'ast> Visit<'ast> for InventoryVisitor<'_, 'ast> {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        self.check_path(&node.path, node.span());
        syn::visit::visit_expr_path(self, node);
    }
}

fn segment_matches(segment: &str, marker: &str) -> bool {
    segment == marker || segment.to_lowercase().starts_with(&marker.to_lowercase())
}

fn quantum_safety(family: PrimitiveFamily, name: &str) -> QuantumSafety {
    match family {
        PrimitiveFamily::Signature | PrimitiveFamily::KemKex => match name {
            "ML-DSA" | "Dilithium" | "Falcon" | "SLH-DSA" | "SPHINCS+" | "XMSS" | "LMS"
            | "ML-KEM" | "Kyber" | "HQC" | "Classic McEliece" | "BIKE" | "NTRU" | "NTRU Prime"
            | "FrodoKEM" => QuantumSafety::QuantumSafe,
            "SIKE" | "Rainbow" | "GeMSS" | "Picnic" => QuantumSafety::QuantumVulnerable,
            _ => QuantumSafety::QuantumVulnerable,
        },
        _ => QuantumSafety::QuantumSafe,
    }
}

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}
