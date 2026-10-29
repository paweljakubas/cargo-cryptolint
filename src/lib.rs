pub mod cli;
pub mod discovery;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::cli::Cli;

pub fn run(cli: Cli) -> Result<()> {
    let manifest = resolve_manifest(&cli.path, cli.manifest_path.as_deref())?;
    let files = discovery::discover(manifest.as_deref(), cli.include_tests, &cli.exclude)?;

    let mut parsed = 0usize;
    let mut item_count = 0usize;
    let mut parse_errors = 0usize;

    for file in &files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                parse_errors += 1;
                if !cli.quiet {
                    eprintln!("warning: cannot read {}: {error}", file.path.display());
                }
                continue;
            }
        };

        match syn::parse_file(&source) {
            Ok(ast) => {
                parsed += 1;
                item_count += ast.items.len();
                if cli.debug_files {
                    println!(
                        "{} ({} items) [{}]",
                        file.path.display(),
                        ast.items.len(),
                        file.package
                    );
                }
            }
            Err(error) => {
                parse_errors += 1;
                if !cli.quiet {
                    eprintln!("warning: cannot parse {}: {error}", file.path.display());
                }
            }
        }
    }

    if !cli.quiet {
        println!(
            "scanned {} files, parsed {} ({} items), {} errors",
            files.len(),
            parsed,
            item_count,
            parse_errors
        );
    }

    Ok(())
}

fn resolve_manifest(path: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(explicit) = explicit {
        if !explicit.exists() {
            anyhow::bail!("manifest not found: {}", explicit.display());
        }
        return Ok(Some(explicit.to_path_buf()));
    }

    if path == Path::new(".") {
        // Let cargo metadata search the current directory.
        return Ok(None);
    }

    let manifest = if path.is_dir() {
        path.join("Cargo.toml")
    } else {
        path.to_path_buf()
    };

    if !manifest.exists() {
        anyhow::bail!("manifest not found: {}", manifest.display());
    }

    Ok(Some(manifest))
}
