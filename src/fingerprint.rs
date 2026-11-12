use std::path::Path;

pub fn normalize_snippet(snippet: &str) -> String {
    snippet
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

pub fn fingerprint(
    rule_id: &str,
    package: &str,
    relative_path: &Path,
    item_path: &str,
    normalized_snippet: &str,
    occurrence: usize,
) -> String {
    let path = relative_path.to_string_lossy().replace('\\', "/");

    let mut hasher = blake3::Hasher::new();
    for part in [
        rule_id,
        package,
        &path,
        item_path,
        normalized_snippet,
        &occurrence.to_string(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update(&[0]);
    }

    format!("blake3:{}", &hasher.finalize().to_hex()[..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_does_not_change_fingerprint() {
        let left = fingerprint(
            "weak-hash/md5",
            "demo",
            Path::new("src/lib.rs"),
            "fn digest",
            &normalize_snippet("md5::compute( data )"),
            1,
        );
        let right = fingerprint(
            "weak-hash/md5",
            "demo",
            Path::new("src/lib.rs"),
            "fn digest",
            &normalize_snippet("md5::compute(data)"),
            1,
        );

        assert_eq!(left, right);
    }

    #[test]
    fn occurrence_disambiguates_identical_snippets() {
        let first = fingerprint(
            "weak-hash/md5",
            "demo",
            Path::new("src/lib.rs"),
            "fn digest",
            "md5::compute(data)",
            1,
        );
        let second = fingerprint(
            "weak-hash/md5",
            "demo",
            Path::new("src/lib.rs"),
            "fn digest",
            "md5::compute(data)",
            2,
        );

        assert_ne!(first, second);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn normalize_is_idempotent(snippet in "\\PC*") {
            let once = normalize_snippet(&snippet);
            let twice = normalize_snippet(&once);
            prop_assert_eq!(once, twice);
        }

        #[test]
        fn normalize_preserves_non_whitespace_order(snippet in "\\PC*") {
            let normalized = normalize_snippet(&snippet);
            let expected: String = snippet.chars().filter(|c| !c.is_whitespace()).collect();
            prop_assert_eq!(normalized, expected);
        }

        #[test]
        fn fingerprint_is_deterministic(
            rule_id in "[a-z/]+",
            package in "[a-z0-9_-]+",
            relative_path in "[a-z/.]+",
            item_path in "[a-zA-Z0-9_ ]+",
            normalized_snippet in "[a-zA-Z0-9_()]+",
            occurrence in 1usize..1000usize
        ) {
            let path = Path::new(&relative_path);
            let left = fingerprint(&rule_id, &package, path, &item_path, &normalized_snippet, occurrence);
            let right = fingerprint(&rule_id, &package, path, &item_path, &normalized_snippet, occurrence);
            prop_assert_eq!(left, right);
        }

        #[test]
        fn occurrence_changes_fingerprint(
            rule_id in "[a-z/]+",
            package in "[a-z0-9_-]+",
            relative_path in "[a-z/.]+",
            item_path in "[a-zA-Z0-9_ ]+",
            normalized_snippet in "[a-zA-Z0-9_()]+",
            occurrence in 1usize..1000usize
        ) {
            let path = Path::new(&relative_path);
            let first = fingerprint(&rule_id, &package, path, &item_path, &normalized_snippet, occurrence);
            let second = fingerprint(&rule_id, &package, path, &item_path, &normalized_snippet, occurrence + 1);
            prop_assert_ne!(first, second);
        }
    }
}
