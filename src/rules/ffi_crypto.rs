use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ItemUse, Path, UseTree};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::NodeInterest;
use crate::rules::Rule;
use crate::rules::path_scan::top_level_local_names;
use crate::span::{location_and_snippet, span_text};

pub static OPENSSL_FFI: OpenSslFfi = OpenSslFfi;

pub struct OpenSslFfi;

const SYMBOLS: &[(&str, &str)] = &[
    ("EVP_md5", "MD5 is cryptographically broken"),
    ("EVP_MD_md5", "MD5 is cryptographically broken"),
    ("EVP_sha1", "SHA-1 is cryptographically broken"),
    ("EVP_MD_sha1", "SHA-1 is cryptographically broken"),
    ("EVP_des_cbc", "DES and 3DES are insecure"),
    ("EVP_des_ecb", "DES and 3DES are insecure"),
    ("EVP_des_ede3_cbc", "DES and 3DES are insecure"),
    ("EVP_des_ede3_ecb", "DES and 3DES are insecure"),
    ("DES_set_key", "DES and 3DES are insecure"),
    ("DES_ncbc_encrypt", "DES and 3DES are insecure"),
    ("EVP_rc4", "RC4 is cryptographically broken"),
    ("RC4_set_key", "RC4 is cryptographically broken"),
    ("RC4", "RC4 is cryptographically broken"),
    (
        "EVP_aes_256_gcm",
        "AEAD cipher via FFI; verify algorithm choice",
    ),
    (
        "EVP_aes_128_gcm",
        "AEAD cipher via FFI; verify algorithm choice",
    ),
    (
        "EVP_chacha20_poly1305",
        "AEAD cipher via FFI; verify algorithm choice",
    ),
    (
        "EVP_PKEY_keygen",
        "Asymmetric key generation via FFI; verify size and algorithm",
    ),
    (
        "EC_KEY_new_by_curve_name",
        "Elliptic-curve key via FFI; verify curve strength",
    ),
    (
        "RSA_generate_key_ex",
        "RSA key generation via FFI; verify size and algorithm",
    ),
];

impl Rule for OpenSslFfi {
    fn id(&self) -> &'static str {
        "ffi-crypto/openssl-weak-symbol"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Path])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let imports = ImportCollector::collect(context.ast);

        let mut visitor = OpenSslFfiVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            symbol_names: imports.symbol_names,
            glob: imports.glob,
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct OpenSslFfiVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    symbol_names: HashSet<String>,
    glob: bool,
    local_names: HashSet<String>,
}

impl OpenSslFfiVisitor<'_, '_> {
    fn is_ffi_call(&self, path: &Path) -> Option<&'static str> {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();

        if segments.is_empty() {
            return None;
        }

        let first = &segments[0];
        if self.local_names.contains(first) {
            return None;
        }

        let last = segments.last().unwrap().as_str();
        let message = SYMBOLS
            .iter()
            .find(|(name, _)| *name == last)
            .map(|(_, m)| *m)?;

        // Imported alias or glob: SymbolName(...)
        if segments.len() == 1 && (self.symbol_names.contains(first) || self.glob) {
            return Some(message);
        }

        // Crate-qualified: openssl_sys::EVP_md5() or boringssl_sys::EVP_md5()
        if segments.len() == 2
            && (first == "openssl_sys" || first == "boringssl_sys")
            && (path.leading_colon.is_some() || self.context.dependencies.contains(first))
        {
            return Some(message);
        }

        None
    }

    fn check_call(&mut self, call: &syn::ExprCall) {
        if let syn::Expr::Path(func) = &*call.func {
            if let Some(message) = self.is_ffi_call(&func.path) {
                self.emit(call.span(), message);
            }
        }
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, message: &'static str) {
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
            "ffi-crypto/openssl-weak-symbol",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "ffi-crypto/openssl-weak-symbol".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::High,
            message: format!("OpenSSL/BoringSSL FFI call: {message}"),
            attack: "FFI crypto calls bypass Rust-level linting and policy enforcement. \
                     Weak or deprecated symbols can be introduced without review, and key \
                     sizes or curves may not match organizational policy."
                .to_string(),
            help: "Prefer vetted Rust crypto crates; if FFI is required, audit every symbol, \
                   key size, and curve, and add an allowlist entry with justification."
                .to_string(),
            references: vec!["CWE-327".to_string(), "NIST SP 800-131A Rev. 2".to_string()],
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }
}

impl<'ast> Visit<'ast> for OpenSslFfiVisitor<'_, 'ast> {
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

struct ImportCollector {
    symbol_names: HashSet<String>,
    glob: bool,
}

impl ImportCollector {
    fn collect(file: &syn::File) -> Self {
        let mut collector = Self {
            symbol_names: HashSet::new(),
            glob: false,
        };
        collector.visit_file(file);
        collector
    }
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_ffi_imports(&node.tree, self);
        syn::visit::visit_item_use(self, node);
    }
}

fn collect_ffi_imports(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "openssl_sys" || path.ident == "boringssl_sys" => {
            collect_symbols(&path.tree, collector);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_ffi_imports(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_symbols(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) => {
            collect_symbols(&path.tree, collector);
        }
        UseTree::Name(name) => {
            collector.symbol_names.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) => {
            collector.symbol_names.insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => collector.glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_symbols(item, collector);
            }
        }
    }
}
