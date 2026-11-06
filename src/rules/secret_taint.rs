use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Expr, FnArg, Local, Pat, PatType, Path, ReturnType, Type};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Fix, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static TAINT_EXPOSURE: TaintExposure = TaintExposure;

pub struct TaintExposure;

impl Rule for TaintExposure {
    fn id(&self) -> &'static str {
        "secret-lifecycle/taint-exposure"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let secret_types = collect_secret_types(context.ast);
        let secret_returning = collect_secret_returning_functions(context.ast, &secret_types);

        let mut visitor = TaintVisitor {
            context,
            findings,
            secret_types,
            secret_returning,
            secret_locals: HashSet::new(),
            self_is_secret: false,
            item_path: Vec::new(),
            occurrences: HashMap::new(),
        };
        visitor.visit_file(context.ast);
    }
}

struct TaintVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    secret_types: HashSet<String>,
    secret_returning: HashSet<String>,
    secret_locals: HashSet<String>,
    self_is_secret: bool,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
}

impl<'a, 'ast> TaintVisitor<'a, 'ast> {
    fn is_secret_type(&self, ty: &Type) -> bool {
        let Type::Path(type_path) = ty else {
            return false;
        };
        let Some(last) = type_path.path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        self.secret_types.contains(&name) || is_secret_like(&name)
    }

    fn is_secret_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => self.is_secret_path(&path.path),
            Expr::Reference(reference) => self.is_secret_expr(&reference.expr),
            Expr::Cast(cast) => self.is_secret_expr(&cast.expr),
            Expr::Paren(paren) => self.is_secret_expr(&paren.expr),
            Expr::Call(call) => self.is_secret_call(&call.func),
            Expr::MethodCall(call) => self.is_secret_expr(&call.receiver),
            Expr::Field(field) => self.is_secret_expr(&field.base),
            _ => false,
        }
    }

    fn is_secret_path(&self, path: &Path) -> bool {
        let Some(last) = path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        if name == "self" && self.self_is_secret {
            return true;
        }
        self.secret_locals.contains(&name)
            || self.secret_types.contains(&name)
            || is_secret_like(&name)
    }

    fn is_secret_call(&self, func: &Expr) -> bool {
        let Expr::Path(path) = func else {
            return false;
        };
        let Some(last) = path.path.segments.last() else {
            return false;
        };
        self.secret_returning.contains(&last.ident.to_string())
    }

    fn add_local(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(ident) => {
                self.secret_locals.insert(ident.ident.to_string());
            }
            Pat::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.add_local(element);
                }
            }
            Pat::Type(pat_type) => {
                if self.is_secret_type(&pat_type.ty) {
                    self.add_local(&pat_type.pat);
                }
            }
            _ => {}
        }
    }

    fn pat_has_secret_type(&self, pat: &Pat) -> bool {
        match pat {
            Pat::Type(pat_type) => self.is_secret_type(&pat_type.ty),
            _ => false,
        }
    }

    fn current_item_path(&self) -> String {
        if self.item_path.is_empty() {
            "<file>".to_string()
        } else {
            self.item_path.join("::")
        }
    }

    fn emit(&mut self, span: Span, sink: &str, suggestion: &str) {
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
            "secret-lifecycle/taint-exposure",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        let fix = Fix {
            description: format!("Avoid exposing secret material through {sink}"),
            location: location.clone(),
            replacement: suggestion.to_string(),
        };

        self.findings.push(Finding {
            rule_id: "secret-lifecycle/taint-exposure".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::Medium,
            message: format!("Secret material may be exposed through {sink}"),
            attack: "Logging, serializing, cloning, or sending secret material can leak keys in \
                     logs, network traffic, or unintended copies."
                .to_string(),
            help: "Use zeroization, sealed debug/display implementations, and encrypted channels \
                   for secret material."
                .to_string(),
            references: vec![
                "CWE-532".to_string(),
                "CWE-319".to_string(),
                "CWE-311".to_string(),
            ],
            location,
            snippet,
            fingerprint,
            allowed: false,
            allow_reason: None,
            allow_ticket: None,
            allow_expires: None,
            fixes: vec![fix],
            ..Finding::default()
        });
    }

    fn check_macro_sink(&mut self, mac: &syn::ExprMacro) {
        self.check_macro_sink_in_macro(&mac.mac);
    }

    fn check_macro_sink_in_macro(&mut self, mac: &syn::Macro) {
        let sink = mac.path.segments.last().map(|s| s.ident.to_string());
        let is_sink = sink.as_ref().is_some_and(|name| {
            matches!(
                name.as_str(),
                "println"
                    | "eprintln"
                    | "print"
                    | "format"
                    | "format_args"
                    | "dbg"
                    | "write"
                    | "writeln"
                    | "panic"
                    | "unreachable"
                    | "todo"
                    | "info"
                    | "warn"
                    | "error"
                    | "debug"
                    | "trace"
            )
        });

        if !is_sink {
            return;
        }

        let tokens = mac.tokens.to_string();
        if self.secret_locals.iter().any(|name| tokens.contains(name)) {
            self.emit(
                mac.span(),
                &format!("{}! macro", sink.unwrap()),
                "/* redacted */",
            );
        }
    }

    fn check_method_call_sink(&mut self, call: &syn::ExprMethodCall) {
        if !self.is_secret_expr(&call.receiver) {
            return;
        }

        let method = call.method.to_string();
        if matches!(
            method.as_str(),
            "to_string" | "to_owned" | "clone" | "serialize" | "send" | "into"
        ) {
            self.emit(
                call.span(),
                &format!(".{method}()"),
                "/* remove or replace with audited operation */",
            );
        }
    }

    fn check_function_sink(&mut self, call: &syn::ExprCall) {
        let Expr::Path(func) = &*call.func else {
            return;
        };
        let Some(last) = func.path.segments.last() else {
            return;
        };
        let name = last.ident.to_string();

        let is_sink = matches!(
            name.as_str(),
            "to_string" | "format" | "write" | "writeln" | "serialize" | "to_vec" | "send"
        );

        if !is_sink {
            return;
        }

        if call.args.iter().any(|arg| self.is_secret_expr(arg)) {
            self.emit(
                call.span(),
                &format!("{name}(...)"),
                "/* remove or replace with audited operation */",
            );
        }
    }
}

impl<'ast> Visit<'ast> for TaintVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved_locals = self.secret_locals.clone();
        self.secret_locals.clear();

        for arg in &node.sig.inputs {
            if let FnArg::Typed(PatType { pat, ty, .. }) = arg {
                if self.is_secret_type(ty) {
                    self.add_local(pat);
                }
            }
        }

        if let ReturnType::Type(_, ty) = &node.sig.output {
            if self.is_secret_type(ty) {
                self.secret_returning.insert(node.sig.ident.to_string());
            }
        }

        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_item_fn(self, node);
        self.item_path.pop();

        self.secret_locals = saved_locals;
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.item_path.push(format!("mod {}", node.ident));
        syn::visit::visit_item_mod(self, node);
        self.item_path.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let saved_self = self.self_is_secret;
        self.self_is_secret = self.is_secret_type(&node.self_ty);
        syn::visit::visit_item_impl(self, node);
        self.self_is_secret = saved_self;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let saved_locals = self.secret_locals.clone();
        self.secret_locals.clear();

        if self.self_is_secret {
            self.secret_locals.insert("self".to_string());
        }

        for arg in &node.sig.inputs {
            if let FnArg::Typed(PatType { pat, ty, .. }) = arg {
                if self.is_secret_type(ty) {
                    self.add_local(pat);
                }
            }
        }

        if let ReturnType::Type(_, ty) = &node.sig.output {
            if self.is_secret_type(ty) {
                self.secret_returning.insert(node.sig.ident.to_string());
            }
        }

        self.item_path.push(format!("fn {}", node.sig.ident));
        syn::visit::visit_impl_item_fn(self, node);
        self.item_path.pop();

        self.secret_locals = saved_locals;
    }

    fn visit_local(&mut self, node: &'ast Local) {
        let is_secret_init = node
            .init
            .as_ref()
            .is_some_and(|init| self.is_secret_expr(&init.expr));

        let is_secret_ty = self.pat_has_secret_type(&node.pat);

        if is_secret_init || is_secret_ty {
            self.add_local(&node.pat);
        }

        syn::visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if self.is_secret_expr(&node.right) {
            if let Expr::Path(path) = &*node.left {
                if let Some(last) = path.path.segments.last() {
                    self.secret_locals.insert(last.ident.to_string());
                }
            }
        }
        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Macro(stmt_macro) = node {
            self.check_macro_sink_in_macro(&stmt_macro.mac);
        }
        syn::visit::visit_stmt(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.check_macro_sink(node);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.check_method_call_sink(node);
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.check_function_sink(node);
        syn::visit::visit_expr_call(self, node);
    }
}

fn collect_secret_types(file: &syn::File) -> HashSet<String> {
    let mut types = HashSet::new();

    for item in &file.items {
        let name = match item {
            syn::Item::Struct(s) => Some(s.ident.to_string()),
            syn::Item::Enum(e) => Some(e.ident.to_string()),
            syn::Item::Type(t) => Some(t.ident.to_string()),
            _ => None,
        };

        if let Some(name) = name {
            if is_secret_like(&name) || derives_zeroize(item) {
                types.insert(name);
            }
        }
    }

    types
}

fn collect_secret_returning_functions(
    file: &syn::File,
    secret_types: &HashSet<String>,
) -> HashSet<String> {
    let mut functions = HashSet::new();

    for item in &file.items {
        let syn::Item::Fn(func) = item else {
            continue;
        };

        let is_secret_return = match &func.sig.output {
            ReturnType::Default => false,
            ReturnType::Type(_, ty) => is_secret_type_path(ty, secret_types),
        };

        if is_secret_return {
            functions.insert(func.sig.ident.to_string());
        }
    }

    functions
}

fn is_secret_type_path(ty: &Type, secret_types: &HashSet<String>) -> bool {
    let Type::Path(type_path) = ty else {
        return false;
    };
    let Some(last) = type_path.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    secret_types.contains(&name) || is_secret_like(&name)
}

fn derives_zeroize(item: &syn::Item) -> bool {
    let attrs = match item {
        syn::Item::Struct(s) => &s.attrs,
        syn::Item::Enum(e) => &e.attrs,
        syn::Item::Type(t) => &t.attrs,
        _ => return false,
    };

    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        if let Ok(list) = attr.meta.require_list() {
            let tokens = list.tokens.to_string();
            if tokens.split(',').any(|part| {
                let trimmed = part.trim();
                trimmed == "Zeroize" || trimmed == "ZeroizeOnDrop"
            }) {
                return true;
            }
        }
    }

    false
}

fn is_secret_like(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("secret")
        || lower.contains("privatekey")
        || lower.contains("privkey")
        || lower.contains("password")
        || lower.contains("seed")
        || lower.contains("mnemonic")
}
