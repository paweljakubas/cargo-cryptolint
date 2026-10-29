use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Item, ItemEnum, ItemImpl, ItemMod, ItemStruct, ItemTrait, ItemType, ItemUnion, ItemUse, Path,
    UseTree,
};

use crate::context::FileContext;
use crate::finding::{Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub const MD5_RULE_ID: &str = "weak-hash/md5";

const MD5_MESSAGE: &str = "MD5 is cryptographically broken";
const MD5_ATTACK: &str = "Collision attacks allow forged certificates, signatures, and integrity checks \
     (for example SHAttered and Flame).";
const MD5_HELP: &str =
    "Use SHA-256 (sha2::Sha256), SHA-3, or BLAKE3; never use MD5 for authentication or integrity.";
const MD5_REFERENCES: &[&str] = &["NIST SP 800-131A Rev. 2", "RFC 6151", "CWE-327"];

pub struct Md5;

pub static MD5: Md5 = Md5;

impl Rule for Md5 {
    fn id(&self) -> &'static str {
        MD5_RULE_ID
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut imports = ImportCollector::default();
        imports.visit_file(context.ast);

        let mut visitor = Md5Visitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            md5_import_root: imports.md5_import_root,
            md5_type_names: imports.md5_type_names,
            md5_glob: imports.md5_glob,
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct Md5Visitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    md5_import_root: bool,
    md5_type_names: HashSet<String>,
    md5_glob: bool,
    local_names: HashSet<String>,
}

impl Md5Visitor<'_, '_> {
    fn has_md5_dependency(&self) -> bool {
        self.context.dependencies.contains("md5")
    }

    fn has_openssl_dependency(&self) -> bool {
        self.context.dependencies.contains("openssl")
            || self.context.dependencies.contains("openssl_sys")
    }

    fn is_md5_path(&self, path: &Path) -> bool {
        let Some(first_segment) = path.segments.first() else {
            return false;
        };
        let first = first_segment.ident.to_string();

        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        let md5_crate = first == "md5"
            && !self.local_names.contains("md5")
            && (path.leading_colon.is_some() || self.md5_import_root || self.has_md5_dependency());

        let md5_type = self.md5_type_names.contains(&first) && !self.local_names.contains(&first);

        let md5_glob = self.md5_glob && first == "Md5" && !self.local_names.contains("Md5");

        let message_digest = self.has_openssl_dependency()
            && segments.len() >= 2
            && segments[segments.len() - 2] == "MessageDigest"
            && segments
                .last()
                .is_some_and(|segment| segment.as_str() == "md5")
            && !self.local_names.contains("MessageDigest");

        md5_crate || md5_type || md5_glob || message_digest
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let mut normalized = normalize_snippet(span_text(self.context.source, span));
        if normalized.is_empty() {
            normalized = normalize_snippet(&snippet);
        }

        let item_path = self.current_item_path();
        let occurrence = {
            let key = (item_path.clone(), normalized.clone());
            let value = self.occurrences.entry(key).or_insert(0);
            *value += 1;
            *value
        };

        let fingerprint = fingerprint(
            MD5_RULE_ID,
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: MD5_RULE_ID,
            severity: Severity::Deny,
            message: MD5_MESSAGE.to_string(),
            attack: MD5_ATTACK,
            help: MD5_HELP,
            references: MD5_REFERENCES,
            location,
            snippet,
            fingerprint,
        });
    }
}

impl<'ast> Visit<'ast> for Md5Visitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast Path) {
        if self.is_md5_path(node) {
            self.emit(node.span());
        }

        syn::visit::visit_path(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.item_path.push("impl".to_string());
        syn::visit::visit_item_impl(self, node);
        self.item_path.pop();
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        self.item_path.push(format!("struct {}", node.ident));
        syn::visit::visit_item_struct(self, node);
        self.item_path.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        self.item_path.push(format!("enum {}", node.ident));
        syn::visit::visit_item_enum(self, node);
        self.item_path.pop();
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.item_path.push(format!("trait {}", node.ident));
        syn::visit::visit_item_trait(self, node);
        self.item_path.pop();
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        self.item_path.push(format!("type {}", node.ident));
        syn::visit::visit_item_type(self, node);
        self.item_path.pop();
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        self.item_path.push(format!("union {}", node.ident));
        syn::visit::visit_item_union(self, node);
        self.item_path.pop();
    }
}

#[derive(Default)]
struct ImportCollector {
    md5_import_root: bool,
    md5_type_names: HashSet<String>,
    md5_glob: bool,
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if uses_md5_crate(&node.tree) {
            self.md5_import_root = true;
            collect_md5_names(&node.tree, &mut self.md5_type_names, &mut self.md5_glob);
        }

        syn::visit::visit_item_use(self, node);
    }
}

fn uses_md5_crate(tree: &UseTree) -> bool {
    match tree {
        UseTree::Path(path) => path.ident == "md5",
        UseTree::Group(group) => group.items.iter().any(uses_md5_crate),
        UseTree::Name(_) | UseTree::Rename(_) | UseTree::Glob(_) => false,
    }
}

fn collect_md5_names(tree: &UseTree, names: &mut HashSet<String>, glob: &mut bool) {
    match tree {
        UseTree::Path(path) => collect_md5_names(&path.tree, names, glob),
        UseTree::Name(name) => {
            if name.ident == "Md5" {
                names.insert(name.ident.to_string());
            }
        }
        UseTree::Rename(rename) => {
            if rename.ident == "Md5" {
                names.insert(rename.rename.to_string());
            }
        }
        UseTree::Glob(_) => *glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_md5_names(item, names, glob);
            }
        }
    }
}

fn top_level_local_names(file: &syn::File) -> HashSet<String> {
    let mut names = HashSet::new();

    for item in &file.items {
        match item {
            Item::Const(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Enum(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Fn(item) => {
                names.insert(item.sig.ident.to_string());
            }
            Item::Mod(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Static(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Struct(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Trait(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Type(item) => {
                names.insert(item.ident.to_string());
            }
            Item::Union(item) => {
                names.insert(item.ident.to_string());
            }
            _ => {}
        }
    }

    names
}
