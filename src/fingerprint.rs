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
