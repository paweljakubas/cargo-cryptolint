use std::path::Path;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::fingerprint::fingerprint;
use crate::rules::Rule;

pub static SBOM_METADATA: SbomMetadata = SbomMetadata;
pub static UNSIGNED_RELEASE: UnsignedRelease = UnsignedRelease;

pub struct SbomMetadata;
pub struct UnsignedRelease;

impl Rule for SbomMetadata {
    fn id(&self) -> &'static str {
        "supply-chain/sbom-metadata"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        if !is_crate_root(context.path) {
            return;
        }

        let manifest = context.package_root.join("Cargo.toml");
        let source = match std::fs::read_to_string(&manifest) {
            Ok(source) => source,
            Err(_) => return,
        };

        let value: toml::Value = match source.parse() {
            Ok(value) => value,
            Err(_) => return,
        };

        let package = match value.get("package") {
            Some(package) => package,
            None => return,
        };

        let mut missing = Vec::new();
        if package.get("license").is_none() && package.get("license-file").is_none() {
            missing.push("license/license-file");
        }
        if package.get("repository").is_none() {
            missing.push("repository");
        }
        if package.get("readme").is_none() {
            missing.push("readme");
        }
        if package.get("description").is_none() {
            missing.push("description");
        }

        if missing.is_empty() {
            return;
        }

        let message = format!(
            "Cargo.toml is missing SBOM-relevant metadata: {}",
            missing.join(", ")
        );
        emit(
            context,
            findings,
            "supply-chain/sbom-metadata",
            &message,
            "Incomplete package metadata makes SBOM generation, license compliance, and supply-chain audit tracing unreliable.",
            "Add license (or license-file), repository, readme, description, and other metadata to the [package] section of Cargo.toml.",
            &["CWE-1104", "OWASP-SBOM", "CycloneDX"],
            Path::new("Cargo.toml"),
            1,
            "",
        );
    }
}

impl Rule for UnsignedRelease {
    fn id(&self) -> &'static str {
        "artifact-security/unsigned-release"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        if !is_crate_root(context.path) {
            return;
        }

        let workflows = context.package_root.join(".github/workflows");
        if !workflows.is_dir() {
            return;
        }

        let entries = match std::fs::read_dir(&workflows) {
            Ok(entries) => entries,
            Err(_) => return,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let extension = path.extension().and_then(|extension| extension.to_str());
            if !matches!(extension, Some("yml") | Some("yaml")) {
                continue;
            }

            let content = match std::fs::read_to_string(&path) {
                Ok(content) => content,
                Err(_) => continue,
            };

            let lower = content
                .to_lowercase()
                .replace("cargo publish --dry-run", "");
            let is_release = [
                "cargo publish",
                "upload-release",
                "github-release",
                "create release",
                "release:",
                "- release",
            ]
            .iter()
            .any(|keyword| lower.contains(keyword));

            if !is_release {
                continue;
            }

            let is_signed = [
                "sigstore",
                "cosign",
                "minisign",
                "gpg",
                "pgp",
                "sign",
                "signature",
                ".sig",
                "checksum",
                "sha256sum",
                "sha512sum",
                "sha-256",
                "sha-512",
                "attest",
            ]
            .iter()
            .any(|keyword| lower.contains(keyword));

            if is_signed {
                continue;
            }

            let relative_path = path
                .strip_prefix(context.package_root)
                .unwrap_or(&path)
                .to_path_buf();
            let message = format!(
                "Release workflow '{}' does not sign or checksum artifacts",
                relative_path.display()
            );
            emit(
                context,
                findings,
                "artifact-security/unsigned-release",
                &message,
                "Unsigned release artifacts can be tampered with in transit, making supply-chain compromise harder to detect.",
                "Sign release artifacts with sigstore/cosign, minisign, GPG, or publish cryptographic checksums (SHA-256/SHA-512) alongside assets.",
                &["CWE-494", "SLSA", "Sigstore"],
                &relative_path,
                1,
                "",
            );
        }
    }
}

fn is_crate_root(path: &Path) -> bool {
    matches!(
        path.as_os_str().to_str(),
        Some("src/lib.rs" | "src/main.rs" | "lib.rs" | "main.rs")
    )
}

#[allow(clippy::too_many_arguments)]
fn emit(
    context: &FileContext<'_>,
    findings: &mut Vec<Finding>,
    rule_id: &str,
    message: &str,
    attack: &str,
    help: &str,
    references: &[&str],
    path: &Path,
    line: usize,
    snippet: &str,
) {
    let fingerprint = fingerprint(
        rule_id,
        context.package,
        path,
        "<metadata>",
        &format!("{rule_id}:{}", path.display()),
        1,
    );

    findings.push(Finding {
        rule_id: rule_id.to_string(),
        severity: Severity::Warn,
        confidence: Confidence::Low,
        message: message.to_string(),
        attack: attack.to_string(),
        help: help.to_string(),
        references: references
            .iter()
            .map(|&reference| reference.to_string())
            .collect(),
        location: Location {
            path: path.to_path_buf(),
            line,
            column: 1,
            end_line: line,
            end_column: 1,
        },
        snippet: snippet.to_string(),
        fingerprint,
        ..Finding::default()
    });
}
