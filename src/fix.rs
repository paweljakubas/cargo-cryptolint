use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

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
        let absolute_path = base_dir.join(relative_path);
        let source = fs::read_to_string(&absolute_path)
            .with_context(|| format!("cannot read {}", absolute_path.display()))?;

        let mut ranges: Vec<(usize, usize, &str, &str)> = fixes
            .iter()
            .map(|fix| {
                let start = byte_offset(&source, fix.location.line, fix.location.column);
                let end = byte_offset(&source, fix.location.end_line, fix.location.end_column);
                (
                    start,
                    end,
                    fix.replacement.as_str(),
                    fix.description.as_str(),
                )
            })
            .collect();

        ranges.sort_by(|left, right| right.0.cmp(&left.0));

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

fn byte_offset(source: &str, line: usize, column: usize) -> usize {
    let mut current_line = 1;
    let mut offset = 0;

    for line_text in source.split_inclusive('\n') {
        if current_line == line {
            let col_offset = line_text
                .chars()
                .take(column.saturating_sub(1))
                .map(|character| character.len_utf8())
                .sum::<usize>();
            return offset + col_offset;
        }
        current_line += 1;
        offset += line_text.len();
    }

    source.len()
}
