use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::ScanOutcome;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rating {
    Missing,
    Weak,
    Moderate,
    Satisfactory,
    Strong,
}

impl Rating {
    fn label(self) -> &'static str {
        match self {
            Self::Missing => "Missing",
            Self::Weak => "Weak",
            Self::Moderate => "Moderate",
            Self::Satisfactory => "Satisfactory",
            Self::Strong => "Strong",
        }
    }
}

struct Criterion {
    name: &'static str,
    rating: Rating,
    evidence: Vec<String>,
    recommendation: &'static str,
}

pub fn overall_grade(outcome: &ScanOutcome, project_path: &Path) -> &'static str {
    let criteria = evaluate(outcome, project_path);
    overall_rating(&criteria).label()
}

pub fn render(outcome: &ScanOutcome, project_path: &Path) -> String {
    let criteria = evaluate(outcome, project_path);
    let overall = overall_rating(&criteria);

    let mut output = String::new();
    output.push_str("# Codebase Security Maturity Scorecard\n\n");
    output.push_str(&format!("**Overall maturity:** {}\n\n", overall.label()));
    output.push_str("| Criterion | Rating | Evidence | Recommendation |\n");
    output.push_str("|-----------|--------|----------|----------------|\n");

    for criterion in &criteria {
        let evidence = if criterion.evidence.is_empty() {
            "—".to_string()
        } else {
            criterion.evidence.join(", ")
        };
        output.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            criterion.name,
            criterion.rating.label(),
            evidence,
            criterion.recommendation
        ));
    }

    output.push_str("\n## Detailed notes\n\n");
    for criterion in &criteria {
        output.push_str(&format!("### {}\n\n", criterion.name));
        output.push_str(&format!("- **Rating:** {}\n", criterion.rating.label()));
        output.push_str("- **Evidence:**\n");
        if criterion.evidence.is_empty() {
            output.push_str("  - None found.\n");
        } else {
            for item in &criterion.evidence {
                output.push_str(&format!("  - {item}\n"));
            }
        }
        output.push_str(&format!(
            "- **Recommendation:** {}\n\n",
            criterion.recommendation
        ));
    }

    output
}

fn evaluate(outcome: &ScanOutcome, project_path: &Path) -> Vec<Criterion> {
    let mut criteria = Vec::new();

    // Documentation.
    let has_readme = project_path.join("README.md").is_file();
    let docs_dir = project_path.join("docs");
    let has_docs = docs_dir.is_dir()
        && fs::read_dir(&docs_dir)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
    let (doc_rating, doc_evidence) = match (has_readme, has_docs) {
        (true, true) => (
            Rating::Strong,
            vec!["README.md".to_string(), "docs/".to_string()],
        ),
        (true, false) => (Rating::Satisfactory, vec!["README.md".to_string()]),
        (false, true) => (Rating::Moderate, vec!["docs/".to_string()]),
        (false, false) => (Rating::Missing, Vec::new()),
    };
    criteria.push(Criterion {
        name: "Documentation",
        rating: doc_rating,
        evidence: doc_evidence,
        recommendation: "Add a README.md and a docs/ directory describing security assumptions and crypto usage.",
    });

    // Testing.
    let tests_dir = project_path.join("tests");
    let has_tests = tests_dir.is_dir();
    let test_count = count_pattern_in_rs_files(project_path, "#[test]");
    let has_ci = has_ci_config(project_path);
    let (test_rating, test_evidence) = match (has_tests, test_count, has_ci) {
        (true, n, true) if n >= 10 => (
            Rating::Strong,
            vec![format!("tests/ ({n} tests)"), "CI config".to_string()],
        ),
        (true, n, true) => (
            Rating::Satisfactory,
            vec![format!("tests/ ({n} tests)"), "CI config".to_string()],
        ),
        (true, n, false) if n >= 5 => (Rating::Moderate, vec![format!("tests/ ({n} tests)")]),
        (true, _, false) => (Rating::Weak, vec!["tests/ present but no CI".to_string()]),
        (false, 0, true) => (Rating::Weak, vec!["CI config but no tests/".to_string()]),
        _ => (Rating::Missing, Vec::new()),
    };
    criteria.push(Criterion {
        name: "Testing & CI",
        rating: test_rating,
        evidence: test_evidence,
        recommendation: "Add unit/integration tests and run them in CI on every pull request.",
    });

    // Access controls.
    let codeowners = project_path.join("CODEOWNERS").is_file()
        || project_path.join(".github/CODEOWNERS").is_file()
        || project_path.join(".gitlab/CODEOWNERS").is_file();
    criteria.push(Criterion {
        name: "Access controls",
        rating: if codeowners {
            Rating::Satisfactory
        } else {
            Rating::Missing
        },
        evidence: if codeowners {
            vec!["CODEOWNERS".to_string()]
        } else {
            Vec::new()
        },
        recommendation: "Add a CODEOWNERS file to enforce review of crypto-sensitive code.",
    });

    // Supply-chain hygiene.
    let has_lock = project_path.join("Cargo.lock").is_file();
    let cargo_deny = project_path.join("deny.toml").is_file();
    let (supply_rating, supply_evidence) = match (has_lock, cargo_deny) {
        (true, true) => (
            Rating::Strong,
            vec!["Cargo.lock".to_string(), "deny.toml".to_string()],
        ),
        (true, false) => (Rating::Moderate, vec!["Cargo.lock".to_string()]),
        (false, true) => (Rating::Weak, vec!["deny.toml".to_string()]),
        (false, false) => (Rating::Missing, Vec::new()),
    };
    criteria.push(Criterion {
        name: "Supply-chain hygiene",
        rating: supply_rating,
        evidence: supply_evidence,
        recommendation: "Commit Cargo.lock and configure cargo-deny to ban vulnerable crypto crates.",
    });

    // Error handling.
    let result_count = count_pattern_in_rs_files(project_path, "Result<");
    let panic_count = count_pattern_in_rs_files(project_path, ".unwrap()");
    let (err_rating, err_evidence) = if result_count > 0 && panic_count == 0 {
        (
            Rating::Strong,
            vec![
                format!("Result< usage: {result_count}"),
                "no unwrap() calls".to_string(),
            ],
        )
    } else if result_count > 0 && panic_count <= 5 {
        (
            Rating::Satisfactory,
            vec![
                format!("Result< usage: {result_count}"),
                format!("unwrap() calls: {panic_count}"),
            ],
        )
    } else if result_count > 0 {
        (
            Rating::Moderate,
            vec![
                format!("Result< usage: {result_count}"),
                format!("unwrap() calls: {panic_count}"),
            ],
        )
    } else if panic_count > 0 {
        (Rating::Weak, vec![format!("unwrap() calls: {panic_count}")])
    } else {
        (Rating::Missing, Vec::new())
    };
    criteria.push(Criterion {
        name: "Error handling",
        rating: err_rating,
        evidence: err_evidence,
        recommendation: "Propagate errors with Result and minimize unwrap/expect in crypto paths.",
    });

    // Configuration.
    let has_config = project_path.join("cargo-cryptolint.toml").is_file();
    criteria.push(Criterion {
        name: "Crypto lint configuration",
        rating: if has_config { Rating::Satisfactory } else { Rating::Missing },
        evidence: if has_config { vec!["cargo-cryptolint.toml".to_string()] } else { Vec::new() },
        recommendation: "Add cargo-cryptolint.toml to declare policy, allowlists, and CI thresholds.",
    });

    // Crypto policy enforcement (CI gate).
    let has_crypto_gate = ci_runs_cryptolint(project_path);
    let has_findings = !outcome.findings.is_empty();
    let (gate_rating, gate_evidence) = match (has_crypto_gate, has_findings) {
        (true, true) => (
            Rating::Satisfactory,
            vec!["CI runs cargo-cryptolint".to_string()],
        ),
        (true, false) => (
            Rating::Strong,
            vec![
                "CI runs cargo-cryptolint".to_string(),
                "no active findings".to_string(),
            ],
        ),
        (false, true) => (Rating::Weak, Vec::new()),
        (false, false) => (Rating::Missing, Vec::new()),
    };
    criteria.push(Criterion {
        name: "Crypto policy enforcement",
        rating: gate_rating,
        evidence: gate_evidence,
        recommendation: "Run cargo-cryptolint in CI and fail builds on new deny-level findings.",
    });

    criteria
}

fn overall_rating(criteria: &[Criterion]) -> Rating {
    let mut counts: BTreeMap<Rating, usize> = BTreeMap::new();
    for criterion in criteria {
        *counts.entry(criterion.rating).or_insert(0) += 1;
    }
    if counts.get(&Rating::Missing).copied().unwrap_or(0) >= 2 {
        return Rating::Weak;
    }
    if counts.get(&Rating::Strong).copied().unwrap_or(0) >= 4 {
        return Rating::Strong;
    }
    if counts.get(&Rating::Satisfactory).copied().unwrap_or(0)
        + counts.get(&Rating::Strong).copied().unwrap_or(0)
        >= 4
    {
        return Rating::Satisfactory;
    }
    Rating::Moderate
}

fn has_ci_config(project_path: &Path) -> bool {
    let candidates: Vec<PathBuf> = vec![
        project_path.join(".github/workflows"),
        project_path.join(".gitlab-ci.yml"),
        project_path.join(".circleci/config.yml"),
        project_path.join("azure-pipelines.yml"),
        project_path.join("Jenkinsfile"),
    ];
    for candidate in candidates {
        if candidate.is_dir() {
            if let Ok(mut entries) = fs::read_dir(&candidate) {
                if entries.next().is_some() {
                    return true;
                }
            }
        } else if candidate.is_file() {
            return true;
        }
    }
    false
}

fn ci_runs_cryptolint(project_path: &Path) -> bool {
    let mut files: Vec<PathBuf> = Vec::new();
    let workflows = project_path.join(".github/workflows");
    if workflows.is_dir() {
        if let Ok(entries) = fs::read_dir(&workflows) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                    files.push(path);
                }
            }
        }
    }
    for candidate in [".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile"] {
        let path = project_path.join(candidate);
        if path.is_file() {
            files.push(path);
        }
    }
    for file in files {
        if let Ok(content) = fs::read_to_string(&file) {
            if content.to_lowercase().contains("cryptolint") {
                return true;
            }
        }
    }
    false
}

fn count_pattern_in_rs_files(project_path: &Path, pattern: &str) -> usize {
    let mut count = 0;
    let src = project_path.join("src");
    let tests = project_path.join("tests");
    for root in [src, tests] {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = walkdir(&root) else {
            continue;
        };
        for path in entries {
            if path.extension().is_some_and(|e| e == "rs") {
                if let Ok(content) = fs::read_to_string(&path) {
                    count += content.matches(pattern).count();
                }
            }
        }
    }
    count
}

fn walkdir(root: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}
