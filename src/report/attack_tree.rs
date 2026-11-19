use std::collections::{BTreeMap, BTreeSet};

use crate::cli::TreeFormat;
use crate::engine::ScanOutcome;
use crate::finding::Finding;

/// Renders an AND/OR attack tree from findings.
///
/// Root: "Compromise system via cryptographic weakness".
/// Children grouped by ATT&CK tactic (treated as OR branches).
/// Leaves are individual findings with rule_id and fingerprint.
pub fn render(outcome: &ScanOutcome, format: TreeFormat) -> String {
    let mut tree = Tree {
        root: Node {
            id: "root".to_string(),
            label: "Compromise system via cryptographic weakness".to_string(),
            kind: NodeKind::And,
        },
        nodes: BTreeMap::new(),
        children: BTreeMap::new(),
    };

    let mut tactic_findings: BTreeMap<&'static str, Vec<&Finding>> = BTreeMap::new();
    for finding in &outcome.findings {
        for tactic in tactics_for_finding(finding) {
            tactic_findings.entry(tactic).or_default().push(finding);
        }
    }

    for (tactic, findings) in tactic_findings {
        let tactic_id = sanitize_id(tactic);
        tree.children
            .entry(tree.root.id.clone())
            .or_default()
            .insert(tactic_id.clone());
        tree.nodes.insert(
            tactic_id.clone(),
            Node {
                id: tactic_id.clone(),
                label: format!("OR: {tactic}"),
                kind: NodeKind::Or,
            },
        );

        for finding in findings {
            let leaf_id = sanitize_id(&format!(
                "{}_{}",
                finding.rule_id.replace('/', "_"),
                &finding.fingerprint[..finding.fingerprint.len().min(16)]
            ));
            tree.children
                .entry(tactic_id.clone())
                .or_default()
                .insert(leaf_id.clone());
            tree.nodes.insert(
                leaf_id.clone(),
                Node {
                    id: leaf_id,
                    label: leaf_label(finding),
                    kind: NodeKind::Leaf,
                },
            );
        }
    }

    match format {
        TreeFormat::Mermaid => render_mermaid(&tree),
        TreeFormat::Dot => render_dot(&tree),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    And,
    Or,
    Leaf,
}

#[derive(Debug, Clone)]
struct Node {
    id: String,
    label: String,
    kind: NodeKind,
}

#[derive(Debug)]
struct Tree {
    root: Node,
    nodes: BTreeMap<String, Node>,
    children: BTreeMap<String, BTreeSet<String>>,
}

fn leaf_label(finding: &Finding) -> String {
    format!(
        "{} ({})",
        finding.rule_id,
        &finding.fingerprint[..finding.fingerprint.len().min(16)]
    )
}

fn sanitize_id(id: &str) -> String {
    id.replace(|c: char| !c.is_alphanumeric() && c != '_', "_")
        .replace("..", "_")
        .trim_start_matches('_')
        .to_string()
}

fn render_mermaid(tree: &Tree) -> String {
    let mut output = String::new();
    output.push_str("graph TD\n");
    output.push_str(&format_node_mermaid(&tree.root, NodeKind::And));
    for node in tree.nodes.values() {
        output.push_str(&format_node_mermaid(node, node.kind));
    }
    for (parent, children) in &tree.children {
        for child in children {
            output.push_str(&format!("    {} --> {}\n", parent, child));
        }
    }
    output
}

fn format_node_mermaid(node: &Node, kind: NodeKind) -> String {
    let shape = match kind {
        NodeKind::And => "([",
        NodeKind::Or => "[[",
        NodeKind::Leaf => "[",
    };
    let close = match kind {
        NodeKind::And => "])",
        NodeKind::Or => "]]",
        NodeKind::Leaf => "]",
    };
    let label = escape_mermaid(&node.label);
    format!("    {id}{shape}{label}{close}\n", id = node.id)
}

fn escape_mermaid(text: &str) -> String {
    text.replace('"', "#quot;")
        .replace('[', "(")
        .replace(']', ")")
        .replace('\n', " ")
}

fn render_dot(tree: &Tree) -> String {
    let mut output = String::new();
    output.push_str("digraph attack_tree {\n");
    output.push_str("    rankdir=TB;\n");
    output.push_str("    node [fontname=Helvetica];\n");
    output.push_str(&format_node_dot(&tree.root, NodeKind::And));
    for node in tree.nodes.values() {
        output.push_str(&format_node_dot(node, node.kind));
    }
    for (parent, children) in &tree.children {
        for child in children {
            output.push_str(&format!("    \"{}\" -> \"{}\";\n", parent, child));
        }
    }
    output.push_str("}\n");
    output
}

fn format_node_dot(node: &Node, kind: NodeKind) -> String {
    let shape = match kind {
        NodeKind::And => "box",
        NodeKind::Or => "diamond",
        NodeKind::Leaf => "ellipse",
    };
    let label = escape_dot(&node.label);
    format!(
        "    \"{id}\" [label=\"{label}\", shape={shape}];\n",
        id = node.id
    )
}

fn escape_dot(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

fn tactics_for_finding(finding: &Finding) -> Vec<&'static str> {
    let mut tactics = BTreeSet::new();
    for technique in &finding.mitre_techniques {
        if let Some(tactic) = tactic_for_technique(technique) {
            tactics.insert(tactic);
        }
    }
    if tactics.is_empty() {
        tactics.insert("Collection");
    }
    tactics.into_iter().collect()
}

fn tactic_for_technique(technique: &str) -> Option<&'static str> {
    match technique {
        "T1550" | "T1552.001" | "T1552.004" | "T1003" => Some("Credential Access"),
        "T1565" | "T1486" => Some("Impact"),
        "T1573" | "T1573.001" | "T1027.013" | "T1071" => Some("Defense Evasion"),
        "T1120" | "T1592" => Some("Discovery"),
        "T1195.001" | "T1588.002" | "T1213" => Some("Resource Development"),
        "T1110" => Some("Credential Access"),
        "T1567" => Some("Exfiltration"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(rule_id: &str) -> Finding {
        let mut finding = Finding::default();
        finding.rule_id = rule_id.to_string();
        finding.fingerprint = "blake3:abcdef0123456789".to_string();
        finding.mitre_techniques = vec!["T1486".to_string()];
        finding
    }

    #[test]
    fn mermaid_starts_with_graph_td() {
        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![sample_finding("weak-hash/md5")],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let output = render(&outcome, TreeFormat::Mermaid);
        assert!(output.starts_with("graph TD"));
        assert!(output.contains("root -->"));
        assert!(output.contains("weak-hash/md5"));
    }

    #[test]
    fn dot_starts_with_digraph() {
        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![sample_finding("rng-misuse/nonce-reuse")],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let output = render(&outcome, TreeFormat::Dot);
        assert!(output.starts_with("digraph attack_tree"));
        assert!(output.contains("->"));
    }
}
