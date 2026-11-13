use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use cargo_metadata::MetadataCommand;
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub package: String,
    pub dependencies: Arc<HashSet<String>>,
    pub package_root: PathBuf,
    pub workspace_root: PathBuf,
    pub is_test: bool,
    pub is_build_script: bool,
}

pub fn discover(
    manifest_path: Option<&Path>,
    include_tests: bool,
    excludes: &[String],
    staged: Option<&HashSet<PathBuf>>,
) -> Result<Vec<DiscoveredFile>> {
    let mut command = MetadataCommand::new();
    if let Some(path) = manifest_path {
        command.manifest_path(path);
    }

    let metadata = command
        .no_deps()
        .exec()
        .context("failed to run `cargo metadata`")?;

    let members: HashSet<_> = metadata.workspace_members.iter().cloned().collect();
    let workspace_root = metadata.workspace_root.as_std_path().to_path_buf();
    let mut seen = HashSet::new();
    let mut files = Vec::new();

    for package in metadata
        .packages
        .iter()
        .filter(|package| members.contains(&package.id))
    {
        let Some(root) = package.manifest_path.parent() else {
            continue;
        };

        let dependencies = Arc::new(package_dependencies(package));
        let overrides = build_overrides(root.as_std_path(), excludes)?;

        let mut builder = WalkBuilder::new(root);
        builder
            .standard_filters(true)
            .follow_links(false)
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                name != "target" && name != ".git" && name != ".dogfood"
            });

        if let Some(overrides) = overrides {
            builder.overrides(overrides);
        }

        for entry in builder.build() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("warning: {error}");
                    continue;
                }
            };

            if !entry.file_type().is_some_and(|kind| kind.is_file()) {
                continue;
            }

            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                continue;
            }

            if let Some(staged) = staged {
                if !staged.contains(path) {
                    continue;
                }
            }

            // Classify relative to the package root: the absolute path may itself
            // contain a `tests/` component (for example, fixtures under `tests/`).
            let relative = path.strip_prefix(root.as_std_path()).unwrap_or(path);
            let is_test = relative.components().any(|component| {
                matches!(
                    component.as_os_str().to_str(),
                    Some("tests" | "examples" | "benches")
                )
            });

            if is_test && !include_tests {
                continue;
            }

            let is_build_script =
                path.file_name().and_then(|name| name.to_str()) == Some("build.rs");

            if !seen.insert(path.to_path_buf()) {
                continue;
            }

            files.push(DiscoveredFile {
                path: path.to_path_buf(),
                relative_path: relative.to_path_buf(),
                package: package.name.to_string(),
                dependencies: Arc::clone(&dependencies),
                package_root: root.as_std_path().to_path_buf(),
                workspace_root: workspace_root.clone(),
                is_test,
                is_build_script,
            });
        }
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(files)
}

fn package_dependencies(package: &cargo_metadata::Package) -> HashSet<String> {
    let mut names = HashSet::new();

    for dependency in &package.dependencies {
        names.insert(dependency.name.replace('-', "_"));
        if let Some(rename) = &dependency.rename {
            names.insert(rename.replace('-', "_"));
        }
    }

    names
}

fn build_overrides(
    root: &Path,
    excludes: &[String],
) -> Result<Option<ignore::overrides::Override>> {
    if excludes.is_empty() {
        return Ok(None);
    }

    let mut builder = OverrideBuilder::new(root);
    for pattern in excludes {
        builder
            .add(pattern)
            .with_context(|| format!("invalid exclude glob: {pattern}"))?;
    }

    Ok(Some(builder.build().context("failed to build excludes")?))
}
