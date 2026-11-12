use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};

/// Detects cryptographic crates in `Cargo.lock` with known security advisories.
pub static VULNERABLE_CRYPTO_CRATE: VulnerableCryptoCrate = VulnerableCryptoCrate;

/// Detects cryptographic crates that implement deprecated algorithms.
pub static DEPRECATED_CRYPTO_CRATE: DeprecatedCryptoCrate = DeprecatedCryptoCrate;

/// Detects cryptographic crates that are unmaintained.
pub static UNMAINTAINED_CRYPTO_DEPENDENCY: UnmaintainedCryptoDependency =
    UnmaintainedCryptoDependency;

pub struct VulnerableCryptoCrate;
pub struct DeprecatedCryptoCrate;
pub struct UnmaintainedCryptoDependency;

/// A known vulnerable cryptographic crate and the first patched version.
struct Advisory {
    crate_name: &'static str,
    patched: &'static str,
    id: &'static str,
    message: &'static str,
    url: &'static str,
}

/// A deprecated cryptographic crate (any version).
struct DeprecatedCrate {
    crate_name: &'static str,
    reason: &'static str,
    replacement: &'static str,
}

/// An unmaintained cryptographic crate (any version).
struct UnmaintainedCrate {
    crate_name: &'static str,
    reason: &'static str,
    replacement: &'static str,
}

const VULNERABLE_CRATES: &[Advisory] = &[
    Advisory {
        crate_name: "rsa",
        patched: "0.10.0",
        id: "RUSTSEC-2023-0071",
        message: "rsa crate is vulnerable to the Marvin timing side-channel attack (CVE-2023-49092).",
        url: "https://rustsec.org/advisories/RUSTSEC-2023-0071.html",
    },
    Advisory {
        crate_name: "openssl",
        patched: "0.10.72",
        id: "RUSTSEC-2025-0022",
        message: "openssl crate before 0.10.72 has use-after-free and lifetime bugs in fetch/ALPN APIs.",
        url: "https://rustsec.org/advisories/RUSTSEC-2025-0022.html",
    },
    Advisory {
        crate_name: "rustls",
        patched: "0.23.19",
        id: "RUSTSEC-2024-0399",
        message: "rustls crate before 0.23.19 has network-reachable panic and handshake-boundary issues.",
        url: "https://rustsec.org/advisories/RUSTSEC-2024-0399.html",
    },
    Advisory {
        crate_name: "ring",
        patched: "0.17.12",
        id: "RUSTSEC-2025-0009",
        message: "ring crate before 0.17.12 may panic when overflow checking is enabled (CVE-2025-4432).",
        url: "https://rustsec.org/advisories/RUSTSEC-2025-0009.html",
    },
];

const DEPRECATED_CRATES: &[DeprecatedCrate] = &[
    DeprecatedCrate {
        crate_name: "md5",
        reason: "MD5 is cryptographically broken and should not be used.",
        replacement: "sha2 crate (SHA-256/SHA-384)",
    },
    DeprecatedCrate {
        crate_name: "sha-1",
        reason: "SHA-1 is deprecated for digital signatures and collision-prone.",
        replacement: "sha2 crate (SHA-256/SHA-384)",
    },
    DeprecatedCrate {
        crate_name: "sha1",
        reason: "SHA-1 is deprecated for digital signatures and collision-prone.",
        replacement: "sha2 crate (SHA-256/SHA-384)",
    },
    DeprecatedCrate {
        crate_name: "ripemd160",
        reason: "RIPEMD-160 is a legacy hash with limited security margin.",
        replacement: "sha2 crate (SHA-256/SHA-384)",
    },
    DeprecatedCrate {
        crate_name: "ripemd",
        reason: "RIPEMD family is a legacy hash with limited security margin.",
        replacement: "sha2 crate (SHA-256/SHA-384)",
    },
    DeprecatedCrate {
        crate_name: "des",
        reason: "DES has an effective 56-bit key and is deprecated.",
        replacement: "aes crate (AES-256-GCM)",
    },
];

const UNMAINTAINED_CRATES: &[UnmaintainedCrate] = &[
    UnmaintainedCrate {
        crate_name: "rust-crypto",
        reason: "rust-crypto has been unmaintained since 2016 and has known AES miscomputation bugs.",
        replacement: "RustCrypto organization crates, ring, or orion",
    },
    UnmaintainedCrate {
        crate_name: "ring",
        reason: "ring versions before 0.17 are unmaintained.",
        replacement: "ring >= 0.17 or aws-lc-rs",
    },
];

/// Parsed Cargo.lock package entry.
#[derive(Debug, serde::Deserialize)]
struct LockPackage {
    name: String,
    version: String,
}

#[derive(Debug, serde::Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockPackage>,
}

fn lockfile_packages(workspace_root: &Path) -> &'static [LockPackage] {
    static CACHE: OnceLock<HashMap<PathBuf, Vec<LockPackage>>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut map = HashMap::new();
            // Errors are intentionally swallowed: a missing or malformed Cargo.lock
            // simply results in an empty package list.
            if let Ok(source) = std::fs::read_to_string(workspace_root.join("Cargo.lock")) {
                if let Ok(lockfile) = toml::from_str::<Lockfile>(&source) {
                    map.insert(workspace_root.to_path_buf(), lockfile.package);
                }
            }
            map
        })
        .get(workspace_root)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Tracks which supply-chain rules have already emitted findings for a given
/// workspace root, so findings are reported exactly once per scan.
fn should_emit(workspace_root: &Path, rule_id: &str) -> bool {
    static EMITTED: Mutex<Option<HashMap<PathBuf, HashSet<String>>>> = Mutex::new(None);
    let mut guard = EMITTED.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    map.entry(workspace_root.to_path_buf())
        .or_default()
        .insert(rule_id.to_string())
}

fn location_in_lockfile(workspace_root: &Path, package: &LockPackage) -> (Location, String) {
    let lock_path = workspace_root.join("Cargo.lock");
    let relative = PathBuf::from("Cargo.lock");
    let source = std::fs::read_to_string(&lock_path).unwrap_or_default();
    let needle = format!(r#"name = "{}""#, package.name);
    for (idx, line) in source.lines().enumerate() {
        if line.trim() == needle {
            let line_no = idx + 1;
            return (
                Location {
                    path: relative,
                    line: line_no,
                    column: 1,
                    end_line: line_no,
                    end_column: line.len() + 1,
                },
                line.to_string(),
            );
        }
    }
    (
        Location {
            path: relative,
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
        },
        format!("{} {}", package.name, package.version),
    )
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    severity: Severity,
    context: &FileContext<'_>,
    package: &LockPackage,
    message: String,
    attack: String,
    help: String,
    references: Vec<String>,
    occurrence: usize,
) -> Finding {
    let (location, snippet) = location_in_lockfile(context.workspace_root, package);
    let normalized = normalize_snippet(&snippet);
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        short_id: crate::rules::short_id_for(rule_id)
            .unwrap_or(rule_id)
            .to_string(),
        confidence: Confidence::High,
        message,
        attack,
        help,
        references,
        location,
        snippet,
        fingerprint: fingerprint(
            rule_id,
            context.package,
            Path::new("Cargo.lock"),
            &package.name,
            &normalized,
            occurrence,
        ),
        ..Default::default()
    }
}

impl Rule for VulnerableCryptoCrate {
    fn id(&self) -> &'static str {
        "supply-chain/vulnerable-crypto-crate"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> Cow<'static, [NodeInterest]> {
        Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        if !should_emit(context.workspace_root, self.id()) {
            return;
        }

        for (occurrence, package) in lockfile_packages(context.workspace_root).iter().enumerate() {
            for advisory in VULNERABLE_CRATES {
                if package.name != advisory.crate_name {
                    continue;
                }
                let Ok(version) = semver::Version::parse(&package.version) else {
                    continue;
                };
                let Ok(patched) = semver::Version::parse(advisory.patched) else {
                    continue;
                };
                if version >= patched {
                    continue;
                }

                findings.push(make_finding(
                    self.id(),
                    self.default_severity(),
                    context,
                    package,
                    format!(
                        "Vulnerable crypto dependency: {} {} ({})",
                        package.name, package.version, advisory.id
                    ),
                    advisory.message.to_string(),
                    format!(
                        "Upgrade {} to >= {}. See {} for details.",
                        package.name, advisory.patched, advisory.url
                    ),
                    vec![advisory.url.to_string()],
                    occurrence + 1,
                ));
            }
        }
    }
}

impl Rule for DeprecatedCryptoCrate {
    fn id(&self) -> &'static str {
        "supply-chain/deprecated-crypto-crate"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> Cow<'static, [NodeInterest]> {
        Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        if !should_emit(context.workspace_root, self.id()) {
            return;
        }

        for (occurrence, package) in lockfile_packages(context.workspace_root).iter().enumerate() {
            for deprecated in DEPRECATED_CRATES {
                if package.name != deprecated.crate_name {
                    continue;
                }
                findings.push(make_finding(
                    self.id(),
                    self.default_severity(),
                    context,
                    package,
                    format!(
                        "Deprecated crypto dependency: {} {}",
                        package.name, package.version
                    ),
                    deprecated.reason.to_string(),
                    format!("Replace {} with {}.", package.name, deprecated.replacement),
                    vec![],
                    occurrence + 1,
                ));
            }
        }
    }
}

impl Rule for UnmaintainedCryptoDependency {
    fn id(&self) -> &'static str {
        "supply-chain/unmaintained-crypto-dependency"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> Cow<'static, [NodeInterest]> {
        Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        if !should_emit(context.workspace_root, self.id()) {
            return;
        }

        for (occurrence, package) in lockfile_packages(context.workspace_root).iter().enumerate() {
            for unmaintained in UNMAINTAINED_CRATES {
                if package.name != unmaintained.crate_name {
                    continue;
                }
                // The "ring < 0.17" entry should not fire on newer ring versions.
                if unmaintained.crate_name == "ring" {
                    if let Ok(version) = semver::Version::parse(&package.version) {
                        if let Ok(cutoff) = semver::Version::parse("0.17.0") {
                            if version >= cutoff {
                                continue;
                            }
                        }
                    }
                }
                findings.push(make_finding(
                    self.id(),
                    self.default_severity(),
                    context,
                    package,
                    format!(
                        "Unmaintained crypto dependency: {} {}",
                        package.name, package.version
                    ),
                    unmaintained.reason.to_string(),
                    format!(
                        "Replace {} with {}.",
                        package.name, unmaintained.replacement
                    ),
                    vec![],
                    occurrence + 1,
                ));
            }
        }
    }
}
