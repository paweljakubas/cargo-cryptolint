use std::collections::{BTreeMap, BTreeSet};

use crate::cli::GraphFormat;
use crate::engine::ScanOutcome;
use crate::finding::Finding;

/// Hardcoded multi-step attack chains. Each edge maps an offensive finding
/// rule to a downstream rule or synthetic objective.
const EDGES: &[(&str, &str)] = &[
    ("rng-misuse/thread-rng", "rng-misuse/predictable-nonce"),
    (
        "rng-misuse/predictable-nonce",
        "primitive-misuse/deterministic-ecdsa",
    ),
    (
        "primitive-misuse/deterministic-ecdsa",
        "objective:signature-forgery",
    ),
    ("weak-hash/md5", "objective:signature-forgery"),
    ("weak-hash/sha1", "objective:signature-forgery"),
    ("weak-rsa/key-size", "objective:credential-recovery"),
    ("weak-curve/unsafe-curve", "objective:credential-recovery"),
    ("primitive-misuse/static-nonce", "rng-misuse/nonce-reuse"),
    ("rng-misuse/nonce-reuse", "objective:plaintext-recovery"),
    (
        "secret-lifecycle/hardcoded-secret",
        "objective:lateral-movement",
    ),
    ("insecure-tls/weak-protocol", "objective:network-downgrade"),
    (
        "supply-chain/vulnerable-crypto-crate",
        "objective:trust-implant",
    ),
];

/// Counts how many multi-step attack edges are present in the current findings.
pub fn attack_path_count(findings: &[crate::finding::Finding]) -> usize {
    let mut count = 0;
    for (src_rule, _dst) in EDGES {
        for finding in findings {
            if finding.rule_id == *src_rule {
                count += 1;
            }
        }
    }
    count
}

/// Returns the longest multi-step chain as a list of human-readable labels.
pub fn longest_chain(findings: &[crate::finding::Finding]) -> Vec<String> {
    let mut best: Vec<String> = Vec::new();
    for finding in findings {
        let mut chain = vec![chain_label(finding)];
        follow_chain(findings, finding, &mut chain, &mut best);
    }
    best
}

fn follow_chain(
    findings: &[crate::finding::Finding],
    current: &crate::finding::Finding,
    chain: &mut Vec<String>,
    best: &mut Vec<String>,
) {
    if chain.len() > best.len() {
        *best = chain.clone();
    }

    for (src_rule, dst) in EDGES {
        if current.rule_id != *src_rule {
            continue;
        }
        if let Some(next) = findings
            .iter()
            .find(|f| f.rule_id == *dst && f.fingerprint != current.fingerprint)
        {
            chain.push(chain_label(next));
            follow_chain(findings, next, chain, best);
            chain.pop();
        } else if dst.starts_with("objective:") {
            chain.push(objective_label(dst));
            if chain.len() > best.len() {
                *best = chain.clone();
            }
            chain.pop();
        }
    }
}

fn chain_label(finding: &crate::finding::Finding) -> String {
    finding.rule_id.clone()
}

pub fn render(outcome: &ScanOutcome, format: GraphFormat) -> String {
    let mut graph = Graph::default();

    // Add a node for every finding.
    for finding in &outcome.findings {
        graph.add_finding_node(finding);
    }

    // Build edges based on the hardcoded chain map.
    for (src_rule, dst) in EDGES {
        for src in &outcome.findings {
            if src.rule_id != *src_rule {
                continue;
            }
            let src_id = node_id(src);

            if let Some(dst_finding) = outcome
                .findings
                .iter()
                .find(|f| f.rule_id == *dst && f.fingerprint != src.fingerprint)
            {
                let dst_id = node_id(dst_finding);
                graph.add_edge(&src_id, &dst_id);
            } else {
                let synthetic = SyntheticNode {
                    id: sanitize_id(dst),
                    label: objective_label(dst),
                };
                graph.add_synthetic_node(synthetic);
                graph.add_edge(&src_id, &sanitize_id(dst));
            }
        }
    }

    match format {
        GraphFormat::Mermaid => render_mermaid(&graph),
        GraphFormat::Dot => render_dot(&graph),
    }
}

#[derive(Debug, Clone)]
struct FindingNode {
    id: String,
    label: String,
}

#[derive(Debug, Clone)]
struct SyntheticNode {
    id: String,
    label: String,
}

#[derive(Debug, Default)]
struct Graph {
    finding_nodes: BTreeMap<String, FindingNode>,
    synthetic_nodes: BTreeMap<String, SyntheticNode>,
    edges: BTreeSet<(String, String)>,
}

impl Graph {
    fn add_finding_node(&mut self, finding: &Finding) {
        let id = node_id(finding);
        self.finding_nodes
            .entry(id.clone())
            .or_insert_with(|| FindingNode {
                id,
                label: format!(
                    "{} ({})",
                    finding.rule_id,
                    &finding.fingerprint[..finding.fingerprint.len().min(12)]
                ),
            });
    }

    fn add_synthetic_node(&mut self, node: SyntheticNode) {
        self.synthetic_nodes.entry(node.id.clone()).or_insert(node);
    }

    fn add_edge(&mut self, from: &str, to: &str) {
        self.edges.insert((from.to_string(), to.to_string()));
    }
}

fn node_id(finding: &Finding) -> String {
    sanitize_id(&finding.fingerprint.replace(':', "_"))
}

fn sanitize_id(id: &str) -> String {
    id.replace(|c: char| !c.is_alphanumeric() && c != '_', "_")
        .replace("..", "_")
        .trim_start_matches('_')
        .to_string()
}

fn objective_label(dst: &str) -> String {
    if let Some(name) = dst.strip_prefix("objective:") {
        return format!("Objective: {}", name.replace('-', " "));
    }
    dst.to_string()
}

fn render_mermaid(graph: &Graph) -> String {
    let mut output = String::new();
    output.push_str("graph TD\n");
    for node in graph.finding_nodes.values() {
        output.push_str(&format!(
            "    {id}[\"{label}\"]\n",
            id = node.id,
            label = escape_mermaid(&node.label)
        ));
    }
    for node in graph.synthetic_nodes.values() {
        output.push_str(&format!(
            "    {id}(({label}))\n",
            id = node.id,
            label = escape_mermaid(&node.label)
        ));
    }
    for (from, to) in &graph.edges {
        output.push_str(&format!("    {from} --> {to}\n"));
    }
    output
}

fn escape_mermaid(text: &str) -> String {
    text.replace('"', "#quot;")
        .replace('[', "(")
        .replace(']', ")")
        .replace('\n', " ")
}

fn render_dot(graph: &Graph) -> String {
    let mut output = String::new();
    output.push_str("digraph attack_graph {\n");
    output.push_str("    rankdir=LR;\n");
    output.push_str("    node [fontname=Helvetica];\n");
    for node in graph.finding_nodes.values() {
        output.push_str(&format!(
            "    \"{id}\" [label=\"{label}\", shape=box];\n",
            id = node.id,
            label = escape_dot(&node.label)
        ));
    }
    for node in graph.synthetic_nodes.values() {
        output.push_str(&format!(
            "    \"{id}\" [label=\"{label}\", shape=ellipse];\n",
            id = node.id,
            label = escape_dot(&node.label)
        ));
    }
    for (from, to) in &graph.edges {
        output.push_str(&format!("    \"{from}\" -> \"{to}\";\n"));
    }
    output.push_str("}\n");
    output
}

fn escape_dot(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule_id: &str, fingerprint: &str) -> Finding {
        let mut finding = Finding::default();
        finding.rule_id = rule_id.to_string();
        finding.fingerprint = fingerprint.to_string();
        finding
    }

    #[test]
    fn mermaid_contains_chain() {
        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![finding(
                "rng-misuse/thread-rng",
                "blake3:thread_rng_aaaaaaaa",
            )],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let output = render(&outcome, GraphFormat::Mermaid);
        assert!(output.starts_with("graph TD"));
        assert!(output.contains("rng-misuse/thread-rng"));
        assert!(output.contains("-->"));
    }

    #[test]
    fn dot_contains_digraph() {
        let outcome = ScanOutcome {
            files_scanned: 1,
            parsed: 1,
            parse_errors: 0,
            findings: vec![finding(
                "primitive-misuse/deterministic-ecdsa",
                "blake3:detecdsa_bbbbbbbb",
            )],
            baselined: vec![],
            allowed: vec![],
            suppressed: vec![],
            resolved: vec![],
            extra_rules: vec![],
            inventory: vec![],
        };
        let output = render(&outcome, GraphFormat::Dot);
        assert!(output.starts_with("digraph attack_graph"));
        assert!(output.contains("->"));
    }
}
