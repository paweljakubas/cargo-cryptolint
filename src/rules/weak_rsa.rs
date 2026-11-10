use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ItemUse, Path, UseTree};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::rules::NodeInterest;
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::rules::path_scan::top_level_local_names;
use crate::span::{location_and_snippet, span_text};

pub static RSA_KEY_SIZE: RsaKeySize = RsaKeySize;

pub struct RsaKeySize;

impl Rule for RsaKeySize {
    fn id(&self) -> &'static str {
        "weak-rsa/key-size"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let imports = ImportCollector::collect(context.ast);

        let min_bits = context
            .config
            .rule_param::<usize>("weak-rsa/key-size", "min_bits")
            .unwrap_or(2048);

        let mut visitor = RsaVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            rsa_private_key_names: imports.rsa_private_key_names,
            rsa_glob: imports.rsa_glob,
            openssl_rsa_names: imports.openssl_rsa_names,
            openssl_glob: imports.openssl_glob,
            local_names: top_level_local_names(context.ast),
            min_bits,
        };

        visitor.visit_file(context.ast);
    }
}

struct RsaVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    rsa_private_key_names: HashSet<String>,
    rsa_glob: bool,
    openssl_rsa_names: HashSet<String>,
    openssl_glob: bool,
    local_names: HashSet<String>,
    min_bits: usize,
}

impl RsaVisitor<'_, '_> {
    fn has_openssl_dependency(&self) -> bool {
        self.context.dependencies.contains("openssl")
            || self.context.dependencies.contains("openssl_sys")
    }

    fn is_rsa_private_key_call(&self, path: &Path) -> bool {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        if segments.is_empty() {
            return false;
        }

        let first = &segments[0];
        if self.local_names.contains(first) {
            return false;
        }

        if segments.last().is_none_or(|s| s != "new") {
            return false;
        }

        // Imported alias: Alias::new(...)
        if segments.len() == 2 && self.rsa_private_key_names.contains(first) {
            return true;
        }

        // Glob import: use rsa::*; then RsaPrivateKey::new(...)
        if segments.len() == 2 && self.rsa_glob && first == "RsaPrivateKey" {
            return true;
        }

        // Crate-qualified: rsa::RsaPrivateKey::new(...)
        if segments.len() == 3
            && first == "rsa"
            && segments[1] == "RsaPrivateKey"
            && (path.leading_colon.is_some() || self.context.dependencies.contains("rsa"))
        {
            return true;
        }

        false
    }

    fn is_openssl_rsa_call(&self, path: &Path) -> bool {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        if segments.is_empty() {
            return false;
        }

        let first = &segments[0];
        if self.local_names.contains(first) {
            return false;
        }

        if segments.last().is_none_or(|s| s != "generate") {
            return false;
        }

        // Imported alias: Alias::generate(...)
        if segments.len() == 2 && self.openssl_rsa_names.contains(first) {
            return true;
        }

        // Glob import: use openssl::rsa::*; then Rsa::generate(...)
        if segments.len() == 2 && self.openssl_glob && first == "Rsa" {
            return true;
        }

        // Crate-qualified: openssl::rsa::Rsa::generate(...)
        if segments.len() == 4
            && first == "openssl"
            && segments[1] == "rsa"
            && segments[2] == "Rsa"
            && self.has_openssl_dependency()
        {
            return true;
        }

        false
    }

    fn check_call(&mut self, call: &syn::ExprCall) {
        let (bits_index, kind) = if let syn::Expr::Path(func) = &*call.func {
            if self.is_rsa_private_key_call(&func.path) {
                (1, RsaKind::PrivateKey)
            } else if self.is_openssl_rsa_call(&func.path) {
                (0, RsaKind::OpenSsl)
            } else {
                return;
            }
        } else {
            return;
        };

        let Some(bits) = call.args.iter().nth(bits_index) else {
            return;
        };

        let span = call.span();
        if let Some((value, literal_span)) = usize_literal(bits) {
            if value < self.min_bits {
                self.emit(span, Some(value), Some(literal_span), kind);
            }
        } else {
            self.emit(span, None, None, kind);
        }
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(
        &mut self,
        span: Span,
        bits: Option<usize>,
        literal_span: Option<Span>,
        _kind: RsaKind,
    ) {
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

        let min = self.min_bits;
        let (severity, message, attack, help, references) = match bits {
            Some(value) => (
                Severity::Deny,
                format!("RSA key size {value} bits is below {min}"),
                format!(
                    "Keys shorter than {min} bits are factorable by modern hardware; NIST \
                     disallows RSA keys below {min} bits since 2014."
                ),
                format!(
                    "Use at least {min} bits (3072+ for long-term); prefer ECDSA/Ed25519 or \
                     RSA-OAEP with >= {min}."
                ),
                vec!["NIST SP 800-131A Rev. 2".to_string(), "CWE-326".to_string()],
            ),
            None => (
                Severity::Warn,
                format!(
                    "RSA key size cannot be statically verified; ensure it is at least {min} bits"
                ),
                format!(
                    "A non-literal key size may be safe, but it cannot be verified statically. \
                     Sub-{min} RSA is deprecated."
                ),
                format!(
                    "Use a compile-time constant >= {min}, or enforce this at runtime with tests."
                ),
                vec!["NIST SP 800-131A Rev. 2".to_string(), "CWE-326".to_string()],
            ),
        };

        let fingerprint = fingerprint(
            "weak-rsa/key-size",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        let mut fixes = Vec::new();
        if let Some(literal_span) = literal_span {
            if let Some((fix_location, _)) =
                location_and_snippet(self.context.source, literal_span, self.context.path)
            {
                let replacement = min.to_string();
                fixes.push(crate::finding::Fix {
                    description: format!("Increase RSA key size to {min} bits"),
                    location: fix_location,
                    replacement,
                });
            }
        }

        self.findings.push(Finding {
            rule_id: "weak-rsa/key-size".to_string(),
            severity,
            confidence: Confidence::High,
            message,
            attack,
            help,
            references,
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });

        if !fixes.is_empty() {
            self.findings.last_mut().unwrap().fixes = fixes;
        }
    }
}

impl<'ast> Visit<'ast> for RsaVisitor<'_, 'ast> {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.check_call(node);
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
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

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        self.item_path.push(format!("type {}", node.ident));
        syn::visit::visit_item_type(self, node);
        self.item_path.pop();
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        self.item_path.push(format!("union {}", node.ident));
        syn::visit::visit_item_union(self, node);
        self.item_path.pop();
    }
}

#[derive(Clone, Copy)]
enum RsaKind {
    PrivateKey,
    OpenSsl,
}

struct ImportCollector {
    rsa_private_key_names: HashSet<String>,
    rsa_glob: bool,
    openssl_rsa_names: HashSet<String>,
    openssl_glob: bool,
}

impl ImportCollector {
    fn collect(file: &syn::File) -> Self {
        let mut collector = Self {
            rsa_private_key_names: HashSet::new(),
            rsa_glob: false,
            openssl_rsa_names: HashSet::new(),
            openssl_glob: false,
        };
        collector.visit_file(file);
        collector
    }
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_rsa_imports(&node.tree, self);
        collect_openssl_rsa_imports(&node.tree, self);
        syn::visit::visit_item_use(self, node);
    }
}

fn collect_rsa_imports(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "rsa" => {
            collect_rsa_names(&path.tree, collector);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_rsa_imports(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_rsa_names(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "RsaPrivateKey" => {
            collect_rsa_names(&path.tree, collector);
        }
        UseTree::Name(name) if name.ident == "RsaPrivateKey" => {
            collector
                .rsa_private_key_names
                .insert(name.ident.to_string());
        }
        UseTree::Rename(rename) if rename.ident == "RsaPrivateKey" => {
            collector
                .rsa_private_key_names
                .insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => collector.rsa_glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_rsa_names(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_openssl_rsa_imports(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "openssl" => {
            collect_openssl_rsa_path(&path.tree, collector);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_openssl_rsa_imports(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_openssl_rsa_path(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "rsa" => {
            collect_openssl_rsa_names(&path.tree, collector);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_openssl_rsa_path(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_openssl_rsa_names(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "Rsa" => {
            collect_openssl_rsa_names(&path.tree, collector);
        }
        UseTree::Name(name) if name.ident == "Rsa" => {
            collector.openssl_rsa_names.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) if rename.ident == "Rsa" => {
            collector
                .openssl_rsa_names
                .insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => collector.openssl_glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_openssl_rsa_names(item, collector);
            }
        }
        _ => {}
    }
}

fn usize_literal(expr: &syn::Expr) -> Option<(usize, Span)> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(int),
            ..
        }) => int.base10_parse().ok().map(|value| (value, int.span())),
        syn::Expr::Group(group) => usize_literal(&group.expr),
        _ => None,
    }
}
