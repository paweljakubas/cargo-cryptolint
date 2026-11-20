use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Expr, Field, FnArg, Local, Member, Pat, PatType, Path, ReturnType, Type};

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
        let secret_fields = collect_secret_fields(context.ast, &secret_types);
        let secret_returning = collect_secret_returning_functions(context.ast, &secret_types);
        let (direct_sinks, exposing_functions) =
            collect_exposing_functions(context.ast, &secret_types, &secret_returning);

        let mut visitor = TaintVisitor {
            context,
            findings,
            secret_types,
            secret_returning,
            exposing_functions,
            direct_sinks,
            secret_locals: HashSet::new(),
            local_types: HashMap::new(),
            secret_fields,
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
    exposing_functions: HashSet<String>,
    direct_sinks: HashSet<String>,
    secret_locals: HashSet<String>,
    local_types: HashMap<String, String>,
    secret_fields: HashMap<String, HashSet<String>>,
    self_is_secret: bool,
    item_path: Vec<String>,
    occurrences: HashMap<(String, String), usize>,
}

impl<'a, 'ast> TaintVisitor<'a, 'ast> {
    fn is_secret_type(&self, ty: &Type) -> bool {
        match ty {
            Type::Reference(reference) => self.is_secret_type(&reference.elem),
            Type::Paren(paren) => self.is_secret_type(&paren.elem),
            Type::Path(type_path) => {
                let Some(last) = type_path.path.segments.last() else {
                    return false;
                };
                let name = last.ident.to_string();
                self.secret_types.contains(&name) || is_secret_like(&name)
            }
            _ => false,
        }
    }

    fn is_secret_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => self.is_secret_path(&path.path),
            Expr::Reference(reference) => self.is_secret_expr(&reference.expr),
            Expr::Cast(cast) => self.is_secret_expr(&cast.expr),
            Expr::Paren(paren) => self.is_secret_expr(&paren.expr),
            Expr::Call(call) => self.is_secret_call(&call.func),
            Expr::MethodCall(call) => {
                self.is_secret_expr(&call.receiver)
                    || self.secret_returning.contains(&call.method.to_string())
            }
            Expr::Field(field) => self.is_secret_field(field),
            _ => false,
        }
    }

    fn is_secret_field(&self, field: &syn::ExprField) -> bool {
        let base_name = match field.base.as_ref() {
            Expr::Path(path) => path.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        };

        let field_name = member_name(&field.member);

        if let Some(base) = base_name.as_ref() {
            if self.secret_locals.contains(base) && self.self_is_secret && base == "self" {
                return true;
            }

            if let Some(ty) = self.local_types.get(base) {
                if let Some(fields) = self.secret_fields.get(ty) {
                    if let Some(name) = &field_name {
                        return fields.contains(name);
                    }
                }
            }
        }

        // Conservative fallback: if the base expression is otherwise secret, treat the whole
        // projection as secret.
        self.is_secret_expr(&field.base)
    }

    fn record_local_type(&mut self, pat: &Pat, ty: &Type) {
        if let Some(name) = type_last_segment(ty) {
            self.record_local_type_for_pat(pat, name.to_string());
        }
    }

    fn record_local_type_for_pat(&mut self, pat: &Pat, type_name: String) {
        match pat {
            Pat::Ident(ident) => {
                self.local_types.insert(ident.ident.to_string(), type_name);
            }
            Pat::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.record_local_type_for_pat(element, type_name.clone());
                }
            }
            Pat::Type(pat_type) => self.record_local_type_for_pat(&pat_type.pat, type_name),
            _ => {}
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
                self.record_local_type_for_pat(&pat_type.pat, type_name(&pat_type.ty));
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

    fn current_function_name(&self) -> Option<&str> {
        self.item_path
            .iter()
            .rev()
            .find_map(|segment| segment.strip_prefix("fn "))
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
                    | "unimplemented"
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
        let mentions_secret = self.secret_locals.iter().any(|name| tokens.contains(name))
            || tokens
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|token| self.secret_types.contains(token) || is_secret_like(token));
        if mentions_secret {
            self.emit(
                mac.span(),
                &format!("{}! macro", sink.unwrap()),
                "/* redacted */",
            );
        }
    }

    fn check_method_call_sink(&mut self, call: &syn::ExprMethodCall) {
        let method = call.method.to_string();
        let receiver_secret = self.is_secret_expr(&call.receiver);
        let arg_secret = call.args.iter().any(|arg| self.is_secret_expr(arg));

        if receiver_secret
            && matches!(
                method.as_str(),
                "to_string" | "to_owned" | "clone" | "serialize" | "send" | "into"
            )
        {
            self.emit(
                call.span(),
                &format!(".{method}()"),
                "/* remove or replace with audited operation */",
            );
            return;
        }

        if arg_secret
            && matches!(
                method.as_str(),
                "write" | "write_all" | "send" | "expect" | "unwrap" | "serialize" | "to_string"
            )
        {
            self.emit(
                call.span(),
                &format!(".{method}(...) with secret argument"),
                "/* remove or replace with audited operation */",
            );
            return;
        }

        if self.exposing_functions.contains(&method) && (arg_secret || receiver_secret) {
            if let Some(current) = self.current_function_name() {
                if self.direct_sinks.contains(current) {
                    return;
                }
            }

            self.emit(
                call.span(),
                &format!("{method}(...) cross-function exposure"),
                "/* do not pass secret material to this helper */",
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
            "to_string"
                | "format"
                | "write"
                | "writeln"
                | "serialize"
                | "to_vec"
                | "to_writer"
                | "send"
                | "get"
                | "post"
                | "put"
                | "patch"
                | "delete"
                | "request"
                | "connect"
                | "create"
                | "set_var"
        );

        if is_sink && call.args.iter().any(|arg| self.is_secret_expr(arg)) {
            self.emit(
                call.span(),
                &format!("{name}(...)"),
                "/* remove or replace with audited operation */",
            );
        }

        if self.exposing_functions.contains(&name)
            && call.args.iter().any(|arg| self.is_secret_expr(arg))
        {
            if let Some(current) = self.current_function_name() {
                if self.direct_sinks.contains(current) {
                    return;
                }
            }

            self.emit(
                call.span(),
                &format!("{name}(...) cross-function exposure"),
                "/* do not pass secret material to this helper */",
            );
        }
    }
}

impl<'ast> Visit<'ast> for TaintVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved_locals = self.secret_locals.clone();
        let saved_types = self.local_types.clone();
        self.secret_locals.clear();
        self.local_types.clear();

        for arg in &node.sig.inputs {
            if let FnArg::Typed(PatType { pat, ty, .. }) = arg {
                self.record_local_type(pat, ty);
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
        self.local_types = saved_types;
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
        let saved_types = self.local_types.clone();
        self.secret_locals.clear();
        self.local_types.clear();

        if self.self_is_secret {
            self.secret_locals.insert("self".to_string());
        }

        for arg in &node.sig.inputs {
            match arg {
                FnArg::Receiver(receiver) => {
                    if let Type::Reference(reference) = receiver.ty.as_ref() {
                        if let Some(name) = type_last_segment(&reference.elem) {
                            self.local_types.insert("self".to_string(), name);
                        }
                        if self.is_secret_type(&reference.elem) {
                            self.secret_locals.insert("self".to_string());
                        }
                    } else {
                        if let Some(name) = type_last_segment(receiver.ty.as_ref()) {
                            self.local_types.insert("self".to_string(), name);
                        }
                        if self.is_secret_type(receiver.ty.as_ref()) {
                            self.secret_locals.insert("self".to_string());
                        }
                    }
                }
                FnArg::Typed(PatType { pat, ty, .. }) => {
                    self.record_local_type(pat, ty);
                    if self.is_secret_type(ty) {
                        self.add_local(pat);
                    }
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
        self.local_types = saved_types;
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

fn collect_secret_fields(
    file: &syn::File,
    secret_types: &HashSet<String>,
) -> HashMap<String, HashSet<String>> {
    let mut fields: HashMap<String, HashSet<String>> = HashMap::new();

    for item in &file.items {
        let (name, all_secret) = match item {
            syn::Item::Struct(s) => (s.ident.to_string(), is_secret_like(&s.ident.to_string())),
            syn::Item::Enum(e) => (e.ident.to_string(), is_secret_like(&e.ident.to_string())),
            _ => continue,
        };

        let mut secret_field_names = HashSet::new();

        if all_secret || derives_zeroize(item) {
            // For types that are themselves secret, every named field is considered secret.
            collect_all_field_names(item, &mut secret_field_names);
        } else {
            collect_secret_typed_field_names(item, secret_types, &mut secret_field_names);
        }

        if !secret_field_names.is_empty() {
            fields.insert(name, secret_field_names);
        }
    }

    fields
}

fn collect_all_field_names(item: &syn::Item, names: &mut HashSet<String>) {
    match item {
        syn::Item::Struct(s) => {
            for field in s.fields.iter() {
                if let Some(name) = field.ident.as_ref() {
                    names.insert(name.to_string());
                }
            }
        }
        syn::Item::Enum(e) => {
            for variant in &e.variants {
                for field in &variant.fields {
                    if let Some(name) = field.ident.as_ref() {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_secret_typed_field_names(
    item: &syn::Item,
    secret_types: &HashSet<String>,
    names: &mut HashSet<String>,
) {
    let fields: Vec<&Field> = match item {
        syn::Item::Struct(s) => s.fields.iter().collect(),
        syn::Item::Enum(e) => e.variants.iter().flat_map(|v| &v.fields).collect(),
        _ => return,
    };

    for field in fields {
        if is_secret_type_path(&field.ty, secret_types) {
            if let Some(name) = field.ident.as_ref() {
                names.insert(name.to_string());
            }
        }
    }
}

fn collect_secret_returning_functions(
    file: &syn::File,
    secret_types: &HashSet<String>,
) -> HashSet<String> {
    let mut functions = HashSet::new();

    for item in &file.items {
        match item {
            syn::Item::Fn(func) => {
                let is_secret_return = match &func.sig.output {
                    ReturnType::Default => false,
                    ReturnType::Type(_, ty) => is_secret_type_path(ty, secret_types),
                };

                if is_secret_return {
                    functions.insert(func.sig.ident.to_string());
                }
            }
            syn::Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(func) = impl_item {
                        let is_secret_return = match &func.sig.output {
                            ReturnType::Default => false,
                            ReturnType::Type(_, ty) => is_secret_type_path(ty, secret_types),
                        };

                        if is_secret_return {
                            functions.insert(func.sig.ident.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    functions
}

fn collect_exposing_functions(
    file: &syn::File,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
) -> (HashSet<String>, HashSet<String>) {
    let mut summaries: Vec<FnSummary> = Vec::new();

    for item in &file.items {
        match item {
            syn::Item::Fn(func) => {
                if let Some(summary) = summarize_function(
                    &func.sig,
                    &func.block,
                    false,
                    secret_types,
                    secret_returning,
                ) {
                    summaries.push(summary);
                }
            }
            syn::Item::Impl(imp) => {
                let self_is_secret = is_secret_type_path(&imp.self_ty, secret_types);
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(func) = impl_item {
                        if let Some(summary) = summarize_function(
                            &func.sig,
                            &func.block,
                            self_is_secret,
                            secret_types,
                            secret_returning,
                        ) {
                            summaries.push(summary);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    compute_exposing_functions(summaries)
}

struct FnSummary {
    name: String,
    calls: Vec<(String, Vec<usize>)>,
    direct_exposure: bool,
}

fn summarize_function(
    sig: &syn::Signature,
    block: &syn::Block,
    self_is_secret: bool,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
) -> Option<FnSummary> {
    let mut locals: HashSet<String> = HashSet::new();
    if self_is_secret {
        locals.insert("self".to_string());
    }

    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = arg {
            if is_secret_type_path(&pat_type.ty, secret_types) {
                add_pat_names(&pat_type.pat, &mut locals);
            }
        }
    }

    if locals.is_empty() {
        return None;
    }

    let mut collector = ExposureCollector {
        secret_types,
        secret_returning,
        locals: &mut locals,
        calls: Vec::new(),
        direct_exposure: false,
    };
    collector.visit_block(block);

    Some(FnSummary {
        name: sig.ident.to_string(),
        calls: collector.calls,
        direct_exposure: collector.direct_exposure,
    })
}

struct ExposureCollector<'a> {
    secret_types: &'a HashSet<String>,
    secret_returning: &'a HashSet<String>,
    locals: &'a mut HashSet<String>,
    calls: Vec<(String, Vec<usize>)>,
    direct_exposure: bool,
}

impl ExposureCollector<'_> {
    fn is_secret_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => self.is_secret_path(&path.path),
            Expr::Reference(reference) => self.is_secret_expr(&reference.expr),
            Expr::Cast(cast) => self.is_secret_expr(&cast.expr),
            Expr::Paren(paren) => self.is_secret_expr(&paren.expr),
            Expr::Call(call) => self.is_secret_call(&call.func),
            Expr::MethodCall(call) => {
                self.is_secret_expr(&call.receiver)
                    || self.secret_returning.contains(&call.method.to_string())
            }
            Expr::Field(field) => self.is_secret_expr(&field.base),
            _ => false,
        }
    }

    fn is_secret_path(&self, path: &Path) -> bool {
        let Some(last) = path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        self.locals.contains(&name) || self.secret_types.contains(&name) || is_secret_like(&name)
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

    fn is_sink_macro(&self, mac: &syn::Macro) -> bool {
        let sink = mac.path.segments.last().map(|s| s.ident.to_string());
        sink.as_ref().is_some_and(|name| {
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
                    | "unimplemented"
                    | "info"
                    | "warn"
                    | "error"
                    | "debug"
                    | "trace"
            )
        })
    }

    fn macro_mentions_secret(&self, mac: &syn::Macro) -> bool {
        let tokens = mac.tokens.to_string();
        self.locals.iter().any(|name| tokens.contains(name))
            || tokens
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|token| self.secret_types.contains(token) || is_secret_like(token))
    }

    fn is_secret_pat_type(&self, pat_type: &syn::PatType) -> bool {
        is_secret_type_path(&pat_type.ty, self.secret_types)
    }
}

impl<'ast> Visit<'ast> for ExposureCollector<'_> {
    fn visit_local(&mut self, node: &'ast Local) {
        let is_secret_init = node
            .init
            .as_ref()
            .is_some_and(|init| self.is_secret_expr(&init.expr));
        let is_secret_ty =
            matches!(&node.pat, Pat::Type(pat_type) if self.is_secret_pat_type(pat_type));

        if is_secret_init || is_secret_ty {
            add_pat_names(&node.pat, self.locals);
        }

        syn::visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if self.is_secret_expr(&node.right) {
            if let Expr::Path(path) = &*node.left {
                if let Some(last) = path.path.segments.last() {
                    self.locals.insert(last.ident.to_string());
                }
            }
        }
        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Macro(stmt_macro) = node {
            let mac = &stmt_macro.mac;
            if self.is_sink_macro(mac) && self.macro_mentions_secret(mac) {
                self.direct_exposure = true;
            }
        }
        syn::visit::visit_stmt(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        let mac = &node.mac;
        if self.is_sink_macro(mac) && self.macro_mentions_secret(mac) {
            self.direct_exposure = true;
        }
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(func) = &*node.func {
            if let Some(last) = func.path.segments.last() {
                let name = last.ident.to_string();
                let secret_indices: Vec<usize> = node
                    .args
                    .iter()
                    .enumerate()
                    .filter(|(_, arg)| self.is_secret_expr(arg))
                    .map(|(idx, _)| idx)
                    .collect();
                if !secret_indices.is_empty() {
                    self.calls.push((name.clone(), secret_indices));
                }

                let is_sink = matches!(
                    name.as_str(),
                    "to_string"
                        | "format"
                        | "write"
                        | "writeln"
                        | "serialize"
                        | "to_vec"
                        | "to_writer"
                        | "send"
                        | "get"
                        | "post"
                        | "put"
                        | "patch"
                        | "delete"
                        | "request"
                        | "connect"
                        | "create"
                        | "set_var"
                );
                if is_sink && node.args.iter().any(|arg| self.is_secret_expr(arg)) {
                    self.direct_exposure = true;
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let receiver_secret = self.is_secret_expr(&node.receiver);
        let arg_secret = node.args.iter().any(|arg| self.is_secret_expr(arg));

        let receiver_sink = receiver_secret
            && matches!(
                method.as_str(),
                "to_string" | "to_owned" | "clone" | "serialize" | "send" | "into"
            );
        let arg_sink = arg_secret
            && matches!(
                method.as_str(),
                "write" | "write_all" | "send" | "expect" | "unwrap" | "serialize" | "to_string"
            );
        if receiver_sink || arg_sink {
            self.direct_exposure = true;
        }

        if arg_secret || receiver_secret {
            let mut secret_indices: Vec<usize> = node
                .args
                .iter()
                .enumerate()
                .filter(|(_, arg)| self.is_secret_expr(arg))
                .map(|(idx, _)| idx)
                .collect();
            if receiver_secret && secret_indices.is_empty() {
                // Receiver-driven secret flow (e.g. secret.method()).
                secret_indices.push(0);
            }
            if !secret_indices.is_empty() {
                self.calls.push((method.clone(), secret_indices));
            }
        }

        syn::visit::visit_expr_method_call(self, node);
    }
}

fn compute_exposing_functions(summaries: Vec<FnSummary>) -> (HashSet<String>, HashSet<String>) {
    let mut direct_sinks: HashSet<String> = HashSet::new();
    let mut exposing: HashSet<String> = HashSet::new();

    for summary in &summaries {
        if summary.direct_exposure {
            direct_sinks.insert(summary.name.clone());
            exposing.insert(summary.name.clone());
        }
    }

    loop {
        let mut changed = false;
        for summary in &summaries {
            if exposing.contains(&summary.name) {
                continue;
            }
            for (callee, _) in &summary.calls {
                if exposing.contains(callee) {
                    exposing.insert(summary.name.clone());
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }

    (direct_sinks, exposing)
}

fn add_pat_names(pat: &Pat, names: &mut HashSet<String>) {
    match pat {
        Pat::Ident(ident) => {
            names.insert(ident.ident.to_string());
        }
        Pat::Tuple(tuple) => {
            for element in &tuple.elems {
                add_pat_names(element, names);
            }
        }
        Pat::Type(pat_type) => add_pat_names(&pat_type.pat, names),
        _ => {}
    }
}

fn is_secret_type_path(ty: &Type, secret_types: &HashSet<String>) -> bool {
    match ty {
        Type::Reference(reference) => is_secret_type_path(&reference.elem, secret_types),
        Type::Paren(paren) => is_secret_type_path(&paren.elem, secret_types),
        Type::Path(type_path) => {
            let Some(last) = type_path.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            secret_types.contains(&name) || is_secret_like(&name)
        }
        _ => false,
    }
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

fn type_name(ty: &Type) -> String {
    type_last_segment(ty).unwrap_or_default()
}

fn type_last_segment(ty: &Type) -> Option<String> {
    match ty {
        Type::Reference(reference) => type_last_segment(&reference.elem),
        Type::Paren(paren) => type_last_segment(&paren.elem),
        Type::Group(group) => type_last_segment(&group.elem),
        Type::Path(type_path) => type_path.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn member_name(member: &Member) -> Option<String> {
    match member {
        Member::Named(ident) => Some(ident.to_string()),
        Member::Unnamed(_) => None,
    }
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
