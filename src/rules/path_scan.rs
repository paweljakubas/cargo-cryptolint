use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Item, ItemEnum, ItemImpl, ItemMod, ItemStruct, ItemTrait, ItemType, ItemUnion, ItemUse, Path,
    UseTree,
};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

#[derive(Clone, Copy)]
pub struct RuleMeta {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: &'static str,
    pub attack: &'static str,
    pub help: &'static str,
    pub references: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub struct CrateMatch {
    pub crate_name: &'static str,
    pub type_names: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub struct PathRule {
    pub meta: RuleMeta,
    pub crate_match: CrateMatch,
    pub openssl_digest: Option<&'static str>,
    pub openssl_cipher_prefixes: &'static [&'static str],
}

impl Rule for PathRule {
    fn id(&self) -> &'static str {
        self.meta.rule_id
    }

    fn default_severity(&self) -> Severity {
        self.meta.severity
    }

    fn confidence(&self) -> Confidence {
        self.meta.confidence
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        scan(context, *self, findings);
    }
}

fn scan(context: &FileContext<'_>, matcher: PathRule, findings: &mut Vec<Finding>) {
    let imports = ImportCollector::collect(context.ast, matcher.crate_match);

    let mut visitor = PathVisitor {
        context,
        findings,
        matcher,
        item_path: Vec::new(),
        occurrences: HashMap::new(),
        import_root: imports.import_root,
        type_names: imports.type_names,
        glob: imports.glob,
        local_names: top_level_local_names(context.ast),
    };

    visitor.visit_file(context.ast);
}

struct PathVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    matcher: PathRule,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    import_root: bool,
    type_names: HashSet<String>,
    glob: bool,
    local_names: HashSet<String>,
}

impl PathVisitor<'_, '_> {
    fn has_openssl_dependency(&self) -> bool {
        self.context.dependencies.contains("openssl")
            || self.context.dependencies.contains("openssl_sys")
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

        let crate_name = self.matcher.crate_match.crate_name;
        let crate_path = first == crate_name
            && !self.local_names.contains(crate_name)
            && (path.leading_colon.is_some()
                || self.import_root
                || self.context.dependencies.contains(crate_name));

        let imported_alias = self.type_names.contains(&first);
        let glob_type = self.glob
            && self
                .matcher
                .crate_match
                .type_names
                .iter()
                .any(|name| *name == first);
        let type_path = (imported_alias || glob_type) && !self.local_names.contains(&first);

        let openssl_digest = self.has_openssl_dependency()
            && self.matcher.openssl_digest.is_some_and(|digest| {
                segments.len() >= 2
                    && segments[segments.len() - 2] == "MessageDigest"
                    && segments
                        .last()
                        .is_some_and(|segment| segment.as_str() == digest)
                    && !self.local_names.contains("MessageDigest")
            });

        let openssl_cipher = self.has_openssl_dependency()
            && !self.matcher.openssl_cipher_prefixes.is_empty()
            && segments.len() >= 2
            && segments[segments.len() - 2] == "Cipher"
            && segments.last().is_some_and(|method| {
                self.matcher
                    .openssl_cipher_prefixes
                    .iter()
                    .any(|prefix| method.starts_with(prefix))
            })
            && !self.local_names.contains("Cipher");

        crate_path || type_path || openssl_digest || openssl_cipher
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

        let meta = self.matcher.meta;
        let fingerprint = fingerprint(
            meta.rule_id,
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: meta.rule_id.to_string(),
            severity: meta.severity,
            message: meta.message.to_string(),
            attack: meta.attack.to_string(),
            help: meta.help.to_string(),
            references: meta.references.iter().map(|&r| r.to_string()).collect(),
            location,
            snippet,
            fingerprint,
            confidence: meta.confidence,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for PathVisitor<'_, 'ast> {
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

struct ImportCollector {
    crate_match: CrateMatch,
    import_root: bool,
    type_names: HashSet<String>,
    glob: bool,
}

impl ImportCollector {
    fn collect(file: &syn::File, crate_match: CrateMatch) -> Self {
        let mut collector = Self {
            crate_match,
            import_root: false,
            type_names: HashSet::new(),
            glob: false,
        };
        collector.visit_file(file);
        collector
    }
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if uses_crate(&node.tree, self.crate_match.crate_name) {
            self.import_root = true;
            collect_names(
                &node.tree,
                self.crate_match.type_names,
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

fn collect_names(
    tree: &UseTree,
    type_names: &'static [&'static str],
    names: &mut HashSet<String>,
    glob: &mut bool,
) {
    match tree {
        UseTree::Path(path) => collect_names(&path.tree, type_names, names, glob),
        UseTree::Name(name) => {
            if type_names.iter().any(|type_name| name.ident == *type_name) {
                names.insert(name.ident.to_string());
            }
        }
        UseTree::Rename(rename) => {
            if type_names
                .iter()
                .any(|type_name| rename.ident == *type_name)
            {
                names.insert(rename.rename.to_string());
            }
        }
        UseTree::Glob(_) => *glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_names(item, type_names, names, glob);
            }
        }
    }
}

pub fn top_level_local_names(file: &syn::File) -> HashSet<String> {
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
