const DIRECTIVE: &str = "cryptolint:ignore";

/// A suppression annotation parsed from a source line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppression {
    /// `None` suppresses every rule on the annotated line; `Some(ids)` suppresses
    /// only the listed rules.
    pub rules: Option<Vec<String>>,
    /// Optional human-readable justification after `--`.
    pub justification: Option<String>,
}

impl Suppression {
    /// Returns true if `rule_id` is covered by this suppression.
    pub fn covers(&self, rule_id: &str) -> bool {
        match &self.rules {
            None => true,
            Some(rules) => rules.iter().any(|id| id == rule_id),
        }
    }
}

/// Parse a single source line looking for a `cryptolint:ignore` directive.
///
/// Supported forms:
/// - `// cryptolint:ignore`
/// - `// cryptolint:ignore rule-id`
/// - `// cryptolint:ignore rule-id -- reason`
/// - `code; // cryptolint:ignore rule-id`
pub fn parse_line(line: &str) -> Option<Suppression> {
    let start = line.find(DIRECTIVE)?;
    let mut rest = &line[start + DIRECTIVE.len()..];

    // The directive must be followed by whitespace, end of line, or `--`.
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }

    rest = rest.trim_start();

    // Split rule list from justification at the first `--`.
    let (rules_part, justification) = if let Some(idx) = rest.find("--") {
        let reason = rest[idx + 2..].trim();
        let reason = if reason.is_empty() {
            None
        } else {
            Some(reason.to_string())
        };
        (&rest[..idx], reason)
    } else {
        (rest, None)
    };

    let rules_part = rules_part.trim();
    let rules = if rules_part.is_empty() {
        None
    } else {
        let ids: Vec<String> = rules_part
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if ids.is_empty() { None } else { Some(ids) }
    };

    Some(Suppression {
        rules,
        justification,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    MissingRules,
    MissingJustification,
}

impl std::fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvalidReason::MissingRules => write!(f, "suppression is missing required rule IDs"),
            InvalidReason::MissingJustification => {
                write!(f, "suppression is missing required justification")
            }
        }
    }
}

/// All suppression annotations found in a source file.
#[derive(Debug, Default, Clone)]
pub struct SuppressionSet {
    by_line: Vec<Option<Suppression>>,
}

impl SuppressionSet {
    pub fn from_source(source: &str) -> Self {
        let mut by_line = Vec::with_capacity(source.lines().count());
        for line in source.lines() {
            by_line.push(parse_line(line));
        }
        Self { by_line }
    }

    pub fn get(&self, line: usize) -> Option<&Suppression> {
        self.by_line.get(line.saturating_sub(1))?.as_ref()
    }

    /// Check whether `rule_id` is suppressed on `line`, honoring requirement flags.
    pub fn is_suppressed(
        &self,
        line: usize,
        rule_id: &str,
        require_rules: bool,
        require_justification: bool,
    ) -> Option<&Suppression> {
        let suppression = self.get(line)?;

        if require_rules && suppression.rules.is_none() {
            return None;
        }
        if require_justification && suppression.justification.is_none() {
            return None;
        }
        if suppression.covers(rule_id) {
            Some(suppression)
        } else {
            None
        }
    }

    /// Return every suppression that is invalid under the given requirement flags.
    pub fn invalid(
        &self,
        require_rules: bool,
        require_justification: bool,
    ) -> Vec<(usize, InvalidReason)> {
        let mut result = Vec::new();
        for (idx, suppression) in self.by_line.iter().enumerate() {
            let Some(suppression) = suppression else {
                continue;
            };
            let line = idx + 1;
            if require_rules && suppression.rules.is_none() {
                result.push((line, InvalidReason::MissingRules));
            }
            if require_justification && suppression.justification.is_none() {
                result.push((line, InvalidReason::MissingJustification));
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_all() {
        let s = parse_line("// cryptolint:ignore").unwrap();
        assert!(s.rules.is_none());
        assert!(s.justification.is_none());
    }

    #[test]
    fn ignore_specific_rule() {
        let s = parse_line("// cryptolint:ignore weak-hash/md5").unwrap();
        assert_eq!(s.rules.unwrap(), vec!["weak-hash/md5"]);
        assert!(s.justification.is_none());
    }

    #[test]
    fn ignore_multiple_rules_with_justification() {
        let s = parse_line("// cryptolint:ignore weak-hash/md5, weak-hash/sha1 -- legacy compat")
            .unwrap();
        assert_eq!(s.rules.unwrap(), vec!["weak-hash/md5", "weak-hash/sha1"]);
        assert_eq!(s.justification.as_deref(), Some("legacy compat"));
    }

    #[test]
    fn trailing_comment() {
        let s = parse_line("let x = md5(); // cryptolint:ignore weak-hash/md5 -- test fixture")
            .unwrap();
        assert_eq!(s.rules.unwrap(), vec!["weak-hash/md5"]);
        assert_eq!(s.justification.as_deref(), Some("test fixture"));
    }

    #[test]
    fn no_directive() {
        assert!(parse_line("let x = md5();").is_none());
    }

    #[test]
    fn set_covers_line() {
        let source = "\nlet x = md5(); // cryptolint:ignore weak-hash/md5\n";
        let set = SuppressionSet::from_source(source);
        assert!(
            set.is_suppressed(2, "weak-hash/md5", false, false)
                .is_some()
        );
        assert!(
            set.is_suppressed(2, "weak-hash/sha1", false, false)
                .is_none()
        );
    }

    #[test]
    fn require_rules_rejects_bare_ignore() {
        let set = SuppressionSet::from_source("// cryptolint:ignore");
        assert!(set.is_suppressed(1, "weak-hash/md5", true, false).is_none());
        let invalid = set.invalid(true, false);
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].1, InvalidReason::MissingRules);
    }

    #[test]
    fn require_justification_rejects_missing_reason() {
        let set = SuppressionSet::from_source("// cryptolint:ignore weak-hash/md5");
        assert!(set.is_suppressed(1, "weak-hash/md5", false, true).is_none());
        let invalid = set.invalid(false, true);
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].1, InvalidReason::MissingJustification);
    }
}
