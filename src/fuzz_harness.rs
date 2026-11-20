use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rayon::prelude::*;
use syn::visit::Visit;

use crate::discovery::{self, DiscoveredFile};

#[derive(Debug, Clone)]
pub struct Target {
    pub package: String,
    pub path: PathBuf,
    pub item_path: Vec<String>,
    pub name: String,
}

pub fn generate(
    dir: &Path,
    manifest_path: Option<&Path>,
    include_tests: bool,
    excludes: &[String],
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dir)
        .with_context(|| format!("cannot create harness directory {}", dir.display()))?;

    let targets = discover_targets(manifest_path, include_tests, excludes)?;

    let mut written = Vec::new();
    if !targets.is_empty() {
        let fuzz_path = dir.join("fuzz_target.rs");
        fs::write(&fuzz_path, fuzz_stub(&targets))
            .with_context(|| format!("cannot write {}", fuzz_path.display()))?;
        written.push(fuzz_path);

        let proptest_path = dir.join("proptest.rs");
        fs::write(&proptest_path, proptest_stub(&targets))
            .with_context(|| format!("cannot write {}", proptest_path.display()))?;
        written.push(proptest_path);
    }

    Ok(written)
}

pub(crate) fn discover_targets(
    manifest_path: Option<&Path>,
    include_tests: bool,
    excludes: &[String],
) -> Result<BTreeSet<Target>> {
    let files = discovery::discover(manifest_path, include_tests, excludes, None)?;
    Ok(if cfg!(test) {
        files.iter().flat_map(targets_in_file).collect()
    } else {
        files.par_iter().flat_map(targets_in_file).collect()
    })
}

fn targets_in_file(file: &DiscoveredFile) -> Vec<Target> {
    let source = match fs::read_to_string(&file.path) {
        Ok(source) => source,
        Err(_) => return Vec::new(),
    };
    let ast = match syn::parse_file(&source) {
        Ok(ast) => ast,
        Err(_) => return Vec::new(),
    };

    let mut visitor = TargetVisitor {
        targets: Vec::new(),
        item_path: Vec::new(),
        package: file.package.clone(),
        path: file.path.clone(),
    };
    visitor.visit_file(&ast);
    visitor.targets
}

struct TargetVisitor {
    targets: Vec<Target>,
    item_path: Vec<String>,
    package: String,
    path: PathBuf,
}

impl<'ast> Visit<'ast> for TargetVisitor {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if is_interesting_name(&node.sig.ident.to_string()) {
            self.targets.push(Target {
                package: self.package.clone(),
                path: self.path.clone(),
                item_path: self.item_path.clone(),
                name: node.sig.ident.to_string(),
            });
        }
        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.item_path.push("impl".to_string());
        syn::visit::visit_item_impl(self, node);
        self.item_path.pop();
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.item_path.push(format!("struct {}", node.ident));
        syn::visit::visit_item_struct(self, node);
        self.item_path.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.item_path.push(format!("enum {}", node.ident));
        syn::visit::visit_item_enum(self, node);
        self.item_path.pop();
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.item_path.push(format!("trait {}", node.ident));
        syn::visit::visit_item_trait(self, node);
        self.item_path.pop();
    }
}

fn is_interesting_name(name: &str) -> bool {
    let prefixes = ["encrypt", "decrypt", "sign", "verify", "parse"];
    for prefix in prefixes {
        if name.starts_with(prefix) {
            return true;
        }
    }
    false
}

pub(crate) fn fuzz_stub(targets: &BTreeSet<Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated cargo-fuzz target stub.\n");
    output.push_str("// Review and adjust input types before running.\n\n");
    output.push_str("#![no_main]\n\n");
    output.push_str("use libfuzzer_sys::fuzz_target;\n\n");
    output.push_str("fuzz_target!(|data: &[u8]| {\n");
    for target in targets {
        output.push_str(&format!(
            "    // TODO: call {}::{}{}\n",
            target.package,
            target.item_path.join("::"),
            if target.item_path.is_empty() {
                target.name.clone()
            } else {
                format!("::{}", target.name)
            }
        ));
        output.push_str(&format!(
            "    // let _ = {}::{}(data);\n",
            target.package, target.name
        ));
    }
    output.push_str("});\n");
    output
}

pub(crate) fn proptest_stub(targets: &BTreeSet<Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated proptest round-trip stub.\n");
    output.push_str("// Review and adjust strategies before running.\n\n");
    output.push_str("use proptest::prelude::*;\n\n");

    for target in targets {
        let fn_name = &target.name;
        let full_path = format!(
            "{}::{}{}",
            target.package,
            target.item_path.join("::"),
            if target.item_path.is_empty() {
                target.name.clone()
            } else {
                format!("::{}", target.name)
            }
        );
        output.push_str(&format!(
            "proptest! {{\n    #[test]\n    fn {fn_name}_round_trip(input in any::<Vec<u8>>()) {{\n        // TODO: implement round-trip via {full_path}\n        let _ = input;\n    }}\n}}\n\n"
        ));
    }

    output
}

impl Ord for Target {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.package
            .cmp(&other.package)
            .then(self.name.cmp(&other.name))
            .then(self.path.cmp(&other.path))
    }
}

impl PartialOrd for Target {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Target {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for Target {}
