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

pub static THREAD_RNG: ThreadRng = ThreadRng;

pub struct ThreadRng;

impl Rule for ThreadRng {
    fn id(&self) -> &'static str {
        "rng-misuse/thread-rng"
    }

    fn default_severity(&self) -> Severity {
        Severity::Deny
    }

    fn confidence(&self) -> Confidence {
        Confidence::High
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let imports = ImportCollector::collect(context.ast);

        let mut visitor = ThreadRngVisitor {
            context,
            findings,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
            thread_rng_names: imports.thread_rng_names,
            thread_rng_glob: imports.thread_rng_glob,
            local_names: top_level_local_names(context.ast),
        };

        visitor.visit_file(context.ast);
    }
}

struct ThreadRngVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
    thread_rng_names: HashSet<String>,
    thread_rng_glob: bool,
    local_names: HashSet<String>,
}

#[derive(Clone, Copy)]
enum ThreadRngKind {
    Unqualified,
    Qualified,
}

impl ThreadRngVisitor<'_, '_> {
    fn is_thread_rng_call(&self, path: &Path) -> Option<ThreadRngKind> {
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

        // Imported alias: thread_rng() or renamed function.
        if segments.len() == 1 && self.thread_rng_names.contains(first) {
            return Some(ThreadRngKind::Unqualified);
        }

        // Glob import: use rand::*; then thread_rng().
        if segments.len() == 1 && self.thread_rng_glob && first == "thread_rng" {
            return Some(ThreadRngKind::Unqualified);
        }

        // Crate-qualified: rand::thread_rng().
        if segments.len() == 2
            && first == "rand"
            && segments[1] == "thread_rng"
            && (path.leading_colon.is_some() || self.context.dependencies.contains("rand"))
        {
            return Some(ThreadRngKind::Qualified);
        }

        None
    }

    fn check_call(&mut self, call: &syn::ExprCall) {
        if let syn::Expr::Path(func) = &*call.func {
            if let Some(kind) = self.is_thread_rng_call(&func.path) {
                self.emit(call.span(), kind);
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

    fn emit(&mut self, span: Span, kind: ThreadRngKind) {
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
            "rng-misuse/thread-rng",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        let mut fixes = Vec::new();
        let replacement = match kind {
            ThreadRngKind::Qualified => "rand::rngs::OsRng",
            ThreadRngKind::Unqualified => "OsRng",
        };
        fixes.push(crate::finding::Fix {
            description: "Replace thread_rng() with OsRng".to_string(),
            location: location.clone(),
            replacement: replacement.to_string(),
        });

        if matches!(kind, ThreadRngKind::Unqualified)
            && !self.context.source.contains("use rand::rngs::OsRng")
        {
            if let Some(insert) = import_insertion_point(self.context.ast, self.context.path) {
                fixes.push(crate::finding::Fix {
                    description: "Add use rand::rngs::OsRng".to_string(),
                    location: insert,
                    replacement: "use rand::rngs::OsRng;\n".to_string(),
                });
            }
        }

        self.findings.push(Finding {
            rule_id: "rng-misuse/thread-rng".to_string(),
            severity: Severity::Deny,
            confidence: Confidence::High,
            message: "thread_rng is not suitable for keys or nonces".to_string(),
            attack: "ThreadRng is a CSPRNG, but it is not fork-safe; its state may be duplicated \
                     across process forks or VM snapshots, breaking uniqueness assumptions for \
                     keys and nonces."
                .to_string(),
            help: "Use rand::rngs::OsRng or another fork-aware CSPRNG for cryptographic keys and \
                    nonces."
                .to_string(),
            references: vec!["Rust rand book: CSPRNGs".to_string(), "CWE-338".to_string()],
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

fn import_insertion_point(
    ast: &syn::File,
    path: &std::path::Path,
) -> Option<crate::finding::Location> {
    let end = ast
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Use(use_item) => Some(use_item.span().end()),
            _ => None,
        })
        .next_back()?;

    Some(crate::finding::Location {
        path: path.to_path_buf(),
        line: end.line,
        column: end.column,
        end_line: end.line,
        end_column: end.column,
    })
}

impl<'ast> Visit<'ast> for ThreadRngVisitor<'_, 'ast> {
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
    thread_rng_names: HashSet<String>,
    thread_rng_glob: bool,
}

impl ImportCollector {
    fn collect(file: &syn::File) -> Self {
        let mut collector = Self {
            thread_rng_names: HashSet::new(),
            thread_rng_glob: false,
        };
        collector.visit_file(file);
        collector
    }
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_thread_rng_imports(&node.tree, self);
        syn::visit::visit_item_use(self, node);
    }
}

fn collect_thread_rng_imports(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "rand" => {
            collect_thread_rng_names(&path.tree, collector);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_thread_rng_imports(item, collector);
            }
        }
        _ => {}
    }
}

fn collect_thread_rng_names(tree: &UseTree, collector: &mut ImportCollector) {
    match tree {
        UseTree::Path(path) if path.ident == "thread_rng" => {
            collector.thread_rng_names.insert("thread_rng".to_string());
        }
        UseTree::Name(name) if name.ident == "thread_rng" => {
            collector.thread_rng_names.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) if rename.ident == "thread_rng" => {
            collector.thread_rng_names.insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => collector.thread_rng_glob = true,
        UseTree::Group(group) => {
            for item in &group.items {
                collect_thread_rng_names(item, collector);
            }
        }
        _ => {}
    }
}
