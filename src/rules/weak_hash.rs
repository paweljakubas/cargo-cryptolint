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

#[derive(Clone, Copy)]
pub struct WeakHash {
    rule_id: &'static str,
    crate_name: &'static str,
    type_name: &'static str,
    digest_method: &'static str,
    message: &'static str,
    attack: &'static str,
    help: &'static str,
    references: &'static [&'static str],
}

pub static MD5: WeakHash = WeakHash {
    rule_id: "weak-hash/md5",
    crate_name: "md5",
    type_name: "Md5",
    digest_method: "md5",
    message: "MD5 is cryptographically broken",
    attack: "Collision attacks allow forged certificates, signatures, and integrity checks \
             (for example SHAttered and Flame).",
    help: "Use SHA-256 (sha2::Sha256), SHA-3, or BLAKE3; never use MD5 for authentication or \
           integrity.",
    references: &["NIST SP 800-131A Rev. 2", "RFC 6151", "CWE-327"],
};

pub static SHA1: WeakHash = WeakHash {
    rule_id: "weak-hash/sha1",
    crate_name: "sha1",
    type_name: "Sha1",
    digest_method: "sha1",
    message: "SHA-1 is cryptographically broken",
    attack: "Chosen-prefix collision attacks (for example SHAttered) allow forged artifacts. \
             SHA-1 is deprecated for signatures, certificates, and integrity checks.",
    help: "Use SHA-256 (sha2::Sha256), SHA-3, or BLAKE3 instead of SHA-1.",
    references: &["NIST SP 800-131A Rev. 2", "SHAttered (2017)", "CWE-327"],
};

impl Rule for WeakHash {
    fn id(&self) -> &'static str {
        self.rule_id
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut imports = ImportCollector::new(self);
        imports.visit_file(context.ast);

        let mut visitor = WeakHashVisitor {
            context,
            findings,
            rule: *self,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            import_root: imports.import_root,
            type_names: imports.type_names,
            glob: imports.glob,
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct WeakHashVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    rule: WeakHash,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    import_root: bool,
    type_names: HashSet<String>,
    glob: bool,
    local_names: HashSet<String>,
}

impl WeakHashVisitor<'_, '_> {
    fn has_dependency(&self, name: &str) -> bool {
        self.context.dependencies.contains(name)
    }

    fn has_openssl_dependency(&self) -> bool {
        self.has_dependency("openssl") || self.has_dependency("openssl_sys")
    }

    fn is_weak_path(&self, path: &Path) -> bool {
        let Some(first_segment) = path.segments.first() else {
            return false;
        };
        let first = first_segment.ident.to_string();

        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        let crate_path = first == self.rule.crate_name
            && !self.local_names.contains(self.rule.crate_name)
            && (path.leading_colon.is_some()
                || self.import_root
                || self.has_dependency(self.rule.crate_name));

        let type_path = self.type_names.contains(&first) && !self.local_names.contains(&first);

        let glob_path = self.glob
            && first == self.rule.type_name
            && !self.local_names.contains(self.rule.type_name);

        let openssl_path = self.has_openssl_dependency()
            && segments.len() >= 2
            && segments[segments.len() - 2] == "MessageDigest"
            && segments
                .last()
                .is_some_and(|segment| segment.as_str() == self.rule.digest_method)
            && !self.local_names.contains("MessageDigest");

        crate_path || type_path || glob_path || openssl_path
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

        let rule = self.rule;
        let fingerprint = fingerprint(
            rule.rule_id,
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: rule.rule_id,
            severity: Severity::Deny,
            message: rule.message.to_string(),
            attack: rule.attack,
            help: rule.help,
            references: rule.references,
            location,
            snippet,
            fingerprint,
        });
    }
}

impl<'ast> Visit<'ast> for WeakHashVisitor<'_, 'ast> {
    fn visit_path(&mut self, node: &'ast Path) {
        if self.is_weak_path(node) {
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

struct ImportCollector<'spec> {
    spec: &'spec WeakHash,
    import_root: bool,
    type_names: HashSet<String>,
    glob: bool,
}

impl<'spec> ImportCollector<'spec> {
    fn new(spec: &'spec WeakHash) -> Self {
        Self {
            spec,
            import_root: false,
            type_names: HashSet::new(),
            glob: false,
        }
    }
}

impl<'ast, 'spec> Visit<'ast> for ImportCollector<'spec> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if uses_crate(&node.tree, self.spec.crate_name) {
            self.import_root = true;
            collect_names(
                &node.tree,
                self.spec.type_name,
                &mut self.type_names,
                &mut self.glob,
            );
        }

        syn::visit::visit_item_use(self, node);
    }
}

fn uses_crate(tree: &UseTree, crate_name: &str) -> bool {
    match tree {
        UseTree::Path(path) => path.ident == crate_name,
        UseTree::Group(group) => group.items.iter().any(|item| uses_crate(item, crate_name)),
        UseTree::Name(_) | UseTree::Rename(_) | UseTree::Glob(_) => false,
    }
}

fn collect_names(tree: &UseTree, type_name: &str, names: &mut HashSet<String>, glob: &mut bool) {
    match tree {
        UseTree::Path(path) => collect_names(&path.tree, type_name, names, glob),
        UseTree::Name(name) => {
            if name.ident == type_name {
                names.insert(name.ident.to_string());
            }
        }
        UseTree::Rename(rename) => {
            if rename.ident == type_name {
                names.insert(rename.rename.to_string());
            }
        }
        UseTree::Glob(_) => *glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_names(item, type_name, names, glob);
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
