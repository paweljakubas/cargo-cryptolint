use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::finding::{Finding, Fix};

pub fn apply_or_dry_run(
    findings: &[Finding],
    base_dir: &Path,
    dry_run: bool,
    quiet: bool,
) -> Result<()> {
    let mut by_file: HashMap<&std::path::Path, Vec<&Fix>> = HashMap::new();

    for finding in findings {
        if finding.allowed {
            continue;
        }
        for fix in &finding.fixes {
            by_file.entry(&*fix.location.path).or_default().push(fix);
        }
    }

    if by_file.is_empty() {
        if !quiet {
            println!("no fixes available");
        }
        return Ok(());
    }

    for (relative_path, fixes) in by_file {
        let absolute_path = resolve_fix_path(base_dir, relative_path)?;
        let source = fs::read_to_string(&absolute_path)
            .with_context(|| format!("cannot read {}", absolute_path.display()))?;

        let mut ranges: Vec<(usize, usize, &str, &str)> = fixes
            .iter()
            .map(|fix| {
                let start = byte_offset(&source, fix.location.line, fix.location.column)
                    .with_context(|| {
                        format!(
                            "fix line {} is outside {}",
                            fix.location.line,
                            absolute_path.display()
                        )
                    })?;
                let end = byte_offset(&source, fix.location.end_line, fix.location.end_column)
                    .with_context(|| {
                        format!(
                            "fix end line {} is outside {}",
                            fix.location.end_line,
                            absolute_path.display()
                        )
                    })?;
                Ok((
                    start,
                    end,
                    fix.replacement.as_str(),
                    fix.description.as_str(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        validate_ranges(&source, &absolute_path, &mut ranges)?;

        let mut new_source = source.clone();
        for (start, end, replacement, description) in ranges {
            if dry_run && !quiet {
                println!(
                    "{}: {}\n-{}\n+{}",
                    absolute_path.display(),
                    description,
                    &source[start..end],
                    replacement
                );
            }
            new_source.replace_range(start..end, replacement);
        }

        if !dry_run {
            fs::write(&absolute_path, new_source)
                .with_context(|| format!("cannot write {}", absolute_path.display()))?;
            if !quiet {
                println!("fixed {}", absolute_path.display());
            }
        }
    }

    Ok(())
}

fn resolve_fix_path(base_dir: &Path, relative_path: &Path) -> Result<PathBuf> {
    if relative_path.is_absolute() {
        bail!("fix path must be relative: {}", relative_path.display());
    }

    let candidate = base_dir.join(relative_path);
    let canonical_base = base_dir
        .canonicalize()
        .with_context(|| format!("cannot resolve base directory {}", base_dir.display()))?;
    let canonical_candidate = candidate
        .canonicalize()
        .with_context(|| format!("cannot resolve fix path {}", candidate.display()))?;
    if !canonical_candidate.starts_with(&canonical_base) {
        bail!(
            "fix path escapes base directory: {}",
            relative_path.display()
        );
    }
    Ok(canonical_candidate)
}

fn validate_ranges(
    source: &str,
    path: &Path,
    ranges: &mut Vec<(usize, usize, &str, &str)>,
) -> Result<()> {
    for &(start, end, ..) in ranges.iter() {
        if start > end || end > source.len() {
            bail!(
                "invalid fix range in {}: {}..{} is outside a {} byte file",
                path.display(),
                start,
                end,
                source.len()
            );
        }
        if !source.is_char_boundary(start) || !source.is_char_boundary(end) {
            bail!(
                "invalid fix range in {}: {}..{} splits a UTF-8 character",
                path.display(),
                start,
                end
            );
        }
    }

    ranges.sort();
    ranges.dedup();
    for pair in ranges.windows(2) {
        if pair[1].0 < pair[0].1 {
            bail!(
                "overlapping fixes in {}: '{}' and '{}'",
                path.display(),
                pair[0].3,
                pair[1].3
            );
        }
    }
    ranges.reverse();
    Ok(())
}

fn byte_offset(source: &str, line: usize, column: usize) -> Option<usize> {
    let mut offset = 0;

    for (current_line, line_text) in (1..).zip(source.split_inclusive('\n')) {
        if current_line == line {
            let col_offset = line_text
                .chars()
                .take(column.saturating_sub(1))
                .map(|character| character.len_utf8())
                .sum::<usize>();
            return Some(offset + col_offset);
        }
        offset += line_text.len();
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Location;

    fn fix(path: &Path, line: usize, column: usize, end_line: usize, end_column: usize) -> Fix {
        Fix {
            description: "test fix".to_string(),
            location: Location {
                path: path.to_path_buf(),
                line,
                column,
                end_line,
                end_column,
            },
            replacement: "replacement".to_string(),
        }
    }

    fn finding_with_fixes(fixes: Vec<Fix>) -> Finding {
        let mut finding = Finding::default();
        finding.fixes = fixes;
        finding
    }

    #[test]
    fn rejects_fix_paths_outside_base_dir() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let outside = temp.path().join("outside.rs");
        fs::create_dir(&base).unwrap();
        fs::write(&outside, "fn main() {}\n").unwrap();

        let error = apply_or_dry_run(
            &[finding_with_fixes(vec![fix(
                Path::new("../outside.rs"),
                1,
                1,
                1,
                2,
            )])],
            &base,
            true,
            true,
        )
        .unwrap_err();

        assert!(error.to_string().contains("escapes base directory"));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "fn main() {}\n");
    }

    #[test]
    fn rejects_out_of_range_fixes() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("lib.rs"), "fn main() {}\n").unwrap();

        let error = apply_or_dry_run(
            &[finding_with_fixes(vec![fix(
                Path::new("lib.rs"),
                99,
                1,
                99,
                2,
            )])],
            temp.path(),
            false,
            true,
        )
        .unwrap_err();

        assert!(error.to_string().contains("fix line 99 is outside"));
        assert_eq!(
            fs::read_to_string(temp.path().join("lib.rs")).unwrap(),
            "fn main() {}\n"
        );
    }

    #[test]
    fn rejects_overlapping_fixes() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("lib.rs"), "fn main() {}\n").unwrap();

        let error = apply_or_dry_run(
            &[finding_with_fixes(vec![
                fix(Path::new("lib.rs"), 1, 1, 1, 5),
                fix(Path::new("lib.rs"), 1, 3, 1, 8),
            ])],
            temp.path(),
            false,
            true,
        )
        .unwrap_err();

        assert!(error.to_string().contains("overlapping fixes"));
        assert_eq!(
            fs::read_to_string(temp.path().join("lib.rs")).unwrap(),
            "fn main() {}\n"
        );
    }

    #[test]
    fn deduplicates_identical_fixes() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("lib.rs"), "old();\n").unwrap();

        apply_or_dry_run(
            &[finding_with_fixes(vec![
                fix(Path::new("lib.rs"), 1, 1, 1, 6),
                fix(Path::new("lib.rs"), 1, 1, 1, 6),
            ])],
            temp.path(),
            false,
            true,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(temp.path().join("lib.rs")).unwrap(),
            "replacement;\n"
        );
    }
}
