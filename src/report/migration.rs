use std::collections::BTreeMap;

use crate::finding::Finding;
use crate::inventory::{InventoryItem, PrimitiveFamily, QuantumSafety};
use crate::recommendations::{Approval, Catalog};

pub fn render(
    inventory: &[InventoryItem],
    findings: &[Finding],
    catalog: &Catalog,
) -> String {
    let mut output = String::new();
    output.push_str("# Crypto-Agility Migration Plan\n\n");
    output.push_str(&format!(
        "Plan generated using the **{}** recommendation authority.\n\n",
        catalog.authority
    ));

    let mut quantum_vulnerable: Vec<&InventoryItem> = Vec::new();
    let mut deprecated: Vec<&InventoryItem> = Vec::new();

    for item in inventory {
        if item.quantum_safety == QuantumSafety::QuantumVulnerable {
            quantum_vulnerable.push(item);
        } else if matches!(item.approval, Approval::Forbidden | Approval::Legacy) {
            deprecated.push(item);
        }
    }

    // Sort by severity signal: signatures first, then key agreement, then hashes/ciphers.
    let sort_key = |item: &&InventoryItem| {
        let family_rank = match item.family {
            PrimitiveFamily::Signature => 0,
            PrimitiveFamily::KemKex => 1,
            PrimitiveFamily::Cipher | PrimitiveFamily::Aead => 2,
            PrimitiveFamily::Hash | PrimitiveFamily::Mac => 3,
            _ => 4,
        };
        (family_rank, item.name)
    };
    quantum_vulnerable.sort_by_key(sort_key);
    deprecated.sort_by_key(sort_key);

    output.push_str("## Priority 1: Quantum-vulnerable signatures and key agreement\n\n");
    if quantum_vulnerable.is_empty() {
        output.push_str("No quantum-vulnerable primitives identified.\n");
    } else {
        output.push_str("| Primitive | Family | Location | Recommended replacement |\n");
        output.push_str("|-----------|--------|----------|-------------------------|\n");
        for item in &quantum_vulnerable {
            output.push_str(&format!(
                "| `{}` | {} | `{}:{}` | {} |\n",
                item.name,
                item.family,
                item.location.path.display(),
                item.location.line,
                replacement_for(item)
            ));
        }
    }

    output.push_str("\n## Priority 2: Deprecated hashes, ciphers, and modes\n\n");
    if deprecated.is_empty() {
        output.push_str("No deprecated primitives identified.\n");
    } else {
        output.push_str("| Primitive | Family | Location | Recommended replacement |\n");
        output.push_str("|-----------|--------|----------|-------------------------|\n");
        for item in &deprecated {
            output.push_str(&format!(
                "| `{}` | {} | `{}:{}` | {} |\n",
                item.name,
                item.family,
                item.location.path.display(),
                item.location.line,
                replacement_for(item)
            ));
        }
    }

    output.push_str("\n## Priority 3: Other findings to address\n\n");
    let findings_by_rule: BTreeMap<String, Vec<&Finding>> =
        findings.iter().fold(BTreeMap::new(), |mut map, finding| {
            map.entry(finding.rule_id.clone())
                .or_default()
                .push(finding);
            map
        });
    if findings_by_rule.is_empty() {
        output.push_str("No additional active findings.\n");
    } else {
        for (rule_id, rule_findings) in &findings_by_rule {
            output.push_str(&format!(
                "- `{}` ({} occurrence(s))\n",
                rule_id,
                rule_findings.len()
            ));
        }
    }

    output.push_str("\n## Algorithm transitions per authority\n\n");
    output.push_str("| From | To | Notes |\n|---|---|---|\n");
    let transitions: &[(&str, &str, &str)] = &[
        (
            "RSA < 3072",
            "RSA 3072+ or Ed25519/ML-DSA",
            "NIST SP 800-131A transition",
        ),
        ("ECDSA P-256 / P-384", "ML-DSA", "NIST PQC migration"),
        ("DH / ECDH", "ML-KEM", "NIST PQC key encapsulation"),
        (
            "SHA-1 / MD5",
            "SHA-256 / SHA-3 / BLAKE3",
            "Collision resistance",
        ),
        (
            "AES-ECB / 3DES",
            "AES-256-GCM / ChaCha20-Poly1305",
            "Authenticated encryption",
        ),
        (
            "RSA-PKCS1v15",
            "RSA-OAEP / RSA-PSS",
            "Padding oracle resistance",
        ),
    ];
    for (from, to, notes) in transitions {
        output.push_str(&format!("| {from} | {to} | {notes} |\n"));
    }

    output.push_str("\n## Migration checklist\n\n");
    output.push_str("- [ ] Inventory all quantum-vulnerable signatures and key agreement.\n");
    output.push_str("- [ ] Pilot ML-KEM and ML-DSA in non-production services.\n");
    output.push_str("- [ ] Replace deprecated hashes and ciphers in data paths.\n");
    output.push_str("- [ ] Update certificate and key-management policies.\n");
    output.push_str("- [ ] Re-scan after each migration wave.\n");

    output
}

fn replacement_for(item: &InventoryItem) -> String {
    item.replacement
        .as_deref()
        .map(|r| format!("`{r}`"))
        .unwrap_or_else(|| "See authority catalog".to_string())
}
