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
        let return_types = collect_return_types(context.ast);
        let mut secret_returning = secret_returning_names(&return_types, &secret_types);
        secret_returning.extend(secret_returning_from_sigs(
            context.ast,
            &secret_types,
            &secret_fields,
        ));
        let (direct_sinks, exposing_functions) = collect_exposing_functions(
            context.ast,
            &secret_types,
            &secret_fields,
            &return_types,
            &secret_returning,
        );

        let mut visitor = TaintVisitor {
            context,
            findings,
            secret_types,
            return_types: &return_types,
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
    return_types: &'a HashMap<String, String>,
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
            Type::Group(group) => self.is_secret_type(&group.elem),
            Type::Tuple(tuple) => tuple.elems.iter().any(|elem| self.is_secret_type(elem)),
            Type::Path(type_path) => self.type_path_is_secret(type_path),
            _ => false,
        }
    }

    fn type_path_is_secret(&self, type_path: &syn::TypePath) -> bool {
        let Some(last) = type_path.path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        if self.secret_types.contains(&name) || is_secret_like(&name) {
            return true;
        }
        if matches!(
            name.as_str(),
            "Option"
                | "Result"
                | "Box"
                | "Arc"
                | "Rc"
                | "Cow"
                | "Pin"
                | "Mutex"
                | "RwLock"
                | "RefCell"
                | "Vec"
                | "Slice"
        ) {
            if let syn::PathArguments::AngleBracketed(args) = &last.arguments {
                return args.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if self.is_secret_type(inner))
                });
            }
        }
        false
    }

    fn is_secret_expr(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => self.is_secret_path(&path.path),
            Expr::Reference(reference) => self.is_secret_expr(&reference.expr),
            Expr::Cast(cast) => self.is_secret_expr(&cast.expr),
            Expr::Paren(paren) => self.is_secret_expr(&paren.expr),
            Expr::Try(expr_try) => self.is_secret_expr(&expr_try.expr),
            Expr::Await(expr_await) => self.is_secret_expr(&expr_await.base),
            Expr::Struct(expr_struct) => expr_struct.path.segments.last().is_some_and(|seg| {
                let name = seg.ident.to_string();
                self.secret_types.contains(&name)
                    || self.secret_fields.contains_key(&name)
                    || is_secret_like(&name)
            }),
            Expr::Tuple(tuple) => tuple
                .elems
                .iter()
                .any(|elem| self.is_secret_expr(elem) || self.expr_has_secret_fields(elem)),
            Expr::Array(array) => array
                .elems
                .iter()
                .any(|elem| self.is_secret_expr(elem) || self.expr_has_secret_fields(elem)),
            Expr::Repeat(repeat) => {
                self.is_secret_expr(&repeat.expr) || self.expr_has_secret_fields(&repeat.expr)
            }
            Expr::Call(call) => {
                self.is_secret_call(&call.func)
                    || (is_wrapper_constructor_call(&call.func)
                        && call.args.iter().any(|arg| {
                            self.is_secret_expr(arg) || self.expr_has_secret_fields(arg)
                        }))
            }
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                self.secret_returning.contains(&method)
                    || self.is_secret_expr(&call.receiver)
                    || (matches!(
                        method.as_str(),
                        "unwrap"
                            | "expect"
                            | "unwrap_or"
                            | "unwrap_or_else"
                            | "unwrap_or_default"
                            | "as_ref"
                            | "as_deref"
                            | "as_mut"
                            | "borrow"
                            | "borrow_mut"
                            | "deref"
                            | "deref_mut"
                            | "clone"
                            | "to_owned"
                            | "into_inner"
                            | "get_mut"
                            | "take"
                            | "into"
                            | "as_slice"
                            | "as_bytes"
                            | "to_vec"
                            | "iter"
                            | "first"
                            | "last"
                            | "get"
                    ) && (self.is_secret_expr(&call.receiver)
                        || self.expr_has_secret_fields(&call.receiver)))
            }
            Expr::Field(field) => self.is_secret_field(field),
            Expr::If(expr_if) => {
                self.block_returns_secret(&expr_if.then_branch)
                    || expr_if
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, b)| self.expr_returns_secret(b))
            }
            Expr::Match(expr_match) => expr_match
                .arms
                .iter()
                .any(|arm| self.expr_returns_secret(&arm.body)),
            Expr::Block(expr_block) => self.block_returns_secret(&expr_block.block),
            _ => false,
        }
    }

    fn expr_returns_secret(&self, expr: &Expr) -> bool {
        self.is_secret_expr(expr) || self.expr_has_secret_fields(expr)
    }

    fn block_returns_secret(&self, block: &syn::Block) -> bool {
        match block.stmts.last() {
            Some(syn::Stmt::Expr(expr, None)) => self.expr_returns_secret(expr),
            _ => false,
        }
    }

    fn expr_has_secret_fields(&self, expr: &Expr) -> bool {
        if let Some(ty) = self.expr_known_type(expr) {
            if self.secret_fields.contains_key(&ty) {
                return true;
            }
        }

        match expr {
            Expr::Field(field) => self.is_secret_field(field),
            Expr::Index(index) => self.expr_has_secret_fields(&index.expr),
            Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
                self.expr_has_secret_fields(&unary.expr)
            }
            Expr::If(expr_if) => {
                self.block_has_secret_fields(&expr_if.then_branch)
                    || expr_if
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, b)| self.expr_has_secret_fields(b))
            }
            Expr::Match(expr_match) => expr_match
                .arms
                .iter()
                .any(|arm| self.expr_has_secret_fields(&arm.body)),
            Expr::Block(expr_block) => self.block_has_secret_fields(&expr_block.block),
            Expr::Paren(paren) => self.expr_has_secret_fields(&paren.expr),
            Expr::Reference(reference) => self.expr_has_secret_fields(&reference.expr),
            Expr::Cast(cast) => self.expr_has_secret_fields(&cast.expr),
            Expr::Try(expr_try) => self.expr_has_secret_fields(&expr_try.expr),
            Expr::Await(expr_await) => self.expr_has_secret_fields(&expr_await.base),
            _ => false,
        }
    }

    fn block_has_secret_fields(&self, block: &syn::Block) -> bool {
        match block.stmts.last() {
            Some(syn::Stmt::Expr(expr, None)) => self.expr_has_secret_fields(expr),
            _ => false,
        }
    }

    fn expr_known_type(&self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Path(path) => path
                .path
                .segments
                .last()
                .and_then(|seg| self.local_types.get(&seg.ident.to_string()).cloned()),
            Expr::Reference(reference) => self.expr_known_type(&reference.expr),
            Expr::Paren(paren) => self.expr_known_type(&paren.expr),
            Expr::Cast(cast) => self.expr_known_type(&cast.expr),
            Expr::Try(expr_try) => self.expr_known_type(&expr_try.expr),
            Expr::Await(expr_await) => self.expr_known_type(&expr_await.base),
            Expr::Struct(expr_struct) => expr_struct
                .path
                .segments
                .last()
                .map(|seg| seg.ident.to_string()),
            Expr::Call(call) => {
                if let Expr::Path(func) = &*call.func {
                    func.path.segments.last().and_then(|seg| {
                        let name = seg.ident.to_string();
                        self.return_types.get(&name).cloned().or_else(|| {
                            if self.secret_types.contains(&name)
                                || self.secret_fields.contains_key(&name)
                                || is_secret_like(&name)
                            {
                                Some(name)
                            } else {
                                None
                            }
                        })
                    })
                } else {
                    None
                }
            }
            Expr::MethodCall(call) => self.return_types.get(&call.method.to_string()).cloned(),
            _ => None,
        }
    }

    fn is_secret_field(&self, field: &syn::ExprField) -> bool {
        let field_name = member_name(&field.member);

        if let Some(name) = &field_name {
            if let Some(ty) = self.expr_known_type(&field.base) {
                if let Some(fields) = self.secret_fields.get(&ty) {
                    if fields.contains(name) {
                        return true;
                    }
                }
            }
        }

        if let Expr::Path(path) = field.base.as_ref() {
            if let Some(base) = path.path.segments.last().map(|s| s.ident.to_string()) {
                if base == "self" && self.self_is_secret {
                    return true;
                }
            }
        }

        self.is_secret_expr(&field.base)
    }

    fn record_local_type_for_pat(&mut self, pat: &Pat, type_name: String) {
        match pat {
            Pat::Ident(ident) => {
                self.local_types
                    .insert(ident.ident.to_string(), type_name.clone());
                if let Some((_, subpat)) = &ident.subpat {
                    self.record_local_type_for_pat(subpat, type_name);
                }
            }
            Pat::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.record_local_type_for_pat(element, type_name.clone());
                }
            }
            Pat::Slice(slice) => {
                for element in &slice.elems {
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
        let name = last.ident.to_string();
        self.secret_returning.contains(&name)
            || self.secret_types.contains(&name)
            || is_secret_like(&name)
    }

    fn add_local(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(ident) => {
                self.secret_locals.insert(ident.ident.to_string());
                if let Some((_, subpat)) = &ident.subpat {
                    self.add_local(subpat);
                }
            }
            Pat::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.add_local(element);
                }
            }
            Pat::TupleStruct(tuple) => {
                for element in &tuple.elems {
                    self.add_local(element);
                }
            }
            Pat::Struct(pat_struct) => {
                for field in &pat_struct.fields {
                    self.add_local(&field.pat);
                }
            }
            Pat::Slice(slice) => {
                for element in &slice.elems {
                    self.add_local(element);
                }
            }
            Pat::Type(pat_type) => {
                self.record_local_type_for_pat(&pat_type.pat, type_name(&pat_type.ty));
                if self.is_secret_type(&pat_type.ty) {
                    self.add_local(&pat_type.pat);
                }
            }
            Pat::Reference(reference) => self.add_local(&reference.pat),
            Pat::Paren(paren) => self.add_local(&paren.pat),
            Pat::Or(pat_or) => {
                for case in &pat_or.cases {
                    self.add_local(case);
                }
            }
            _ => {}
        }
    }

    fn add_secret_field_bindings(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(ident) => {
                if let Some((_, subpat)) = &ident.subpat {
                    self.add_secret_field_bindings(subpat);
                }
            }
            Pat::Struct(pat_struct) => {
                let fields = pat_struct
                    .path
                    .segments
                    .last()
                    .and_then(|seg| self.secret_fields.get(&seg.ident.to_string()).cloned());
                for field in &pat_struct.fields {
                    if let Some(name) = member_name(&field.member) {
                        if fields.as_ref().is_some_and(|fs| fs.contains(&name)) {
                            self.add_local(&field.pat);
                        } else {
                            self.add_secret_field_bindings(&field.pat);
                        }
                    } else {
                        self.add_secret_field_bindings(&field.pat);
                    }
                }
            }
            Pat::Tuple(tuple) => {
                for elem in &tuple.elems {
                    self.add_secret_field_bindings(elem);
                }
            }
            Pat::TupleStruct(tuple) => {
                for elem in &tuple.elems {
                    self.add_secret_field_bindings(elem);
                }
            }
            Pat::Slice(slice) => {
                for elem in &slice.elems {
                    self.add_secret_field_bindings(elem);
                }
            }
            Pat::Reference(reference) => self.add_secret_field_bindings(&reference.pat),
            Pat::Paren(paren) => self.add_secret_field_bindings(&paren.pat),
            Pat::Type(pat_type) => self.add_secret_field_bindings(&pat_type.pat),
            Pat::Or(pat_or) => {
                for case in &pat_or.cases {
                    self.add_secret_field_bindings(case);
                }
            }
            _ => {}
        }
    }

    fn add_cond_secret_field_bindings(&mut self, expr: &Expr) {
        match expr {
            Expr::Let(expr_let) => {
                self.add_secret_field_bindings(&expr_let.pat);
                if self.is_secret_expr(&expr_let.expr)
                    || self.expr_has_secret_fields(&expr_let.expr)
                {
                    self.add_local(&expr_let.pat);
                }
            }
            Expr::Binary(binary) if matches!(binary.op, syn::BinOp::And(_)) => {
                self.add_cond_secret_field_bindings(&binary.left);
                self.add_cond_secret_field_bindings(&binary.right);
            }
            Expr::Paren(paren) => self.add_cond_secret_field_bindings(&paren.expr),
            Expr::Group(group) => self.add_cond_secret_field_bindings(&group.expr),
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

        let tokens = tokens_without_string_literals(&mac.tokens);
        let mentions_secret = self.secret_locals.iter().any(|name| tokens.contains(name))
            || tokens
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|token| {
                    self.secret_types.contains(token)
                        || is_secret_like(token)
                        || self
                            .secret_fields
                            .values()
                            .any(|fields| fields.contains(token))
                        || self
                            .local_types
                            .get(token)
                            .is_some_and(|ty| self.secret_fields.contains_key(ty))
                });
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
        let receiver_value_secret = self.is_secret_expr(&call.receiver);
        let receiver_carries_secret =
            receiver_value_secret || self.expr_has_secret_fields(&call.receiver);
        let arg_value_secret = call.args.iter().any(|arg| self.is_secret_expr(arg));
        let arg_carries_secret = call
            .args
            .iter()
            .any(|arg| self.is_secret_expr(arg) || self.expr_has_secret_fields(arg));

        if receiver_value_secret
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

        if arg_value_secret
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

        if self.exposing_functions.contains(&method)
            && (arg_carries_secret || receiver_carries_secret)
        {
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

        let has_secret_value_arg = call.args.iter().any(|arg| self.is_secret_expr(arg));
        let has_secret_carrying_arg = call
            .args
            .iter()
            .any(|arg| self.is_secret_expr(arg) || self.expr_has_secret_fields(arg));

        if is_sink && has_secret_value_arg {
            self.emit(
                call.span(),
                &format!("{name}(...)"),
                "/* remove or replace with audited operation */",
            );
        }

        if self.exposing_functions.contains(&name) && has_secret_carrying_arg {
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
                if let Some(name) = type_last_segment(ty) {
                    self.record_local_type_for_pat(pat, name);
                }
                self.add_secret_field_bindings(pat);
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
                    if let Some(name) = type_last_segment(ty) {
                        self.record_local_type_for_pat(pat, name);
                    }
                    self.add_secret_field_bindings(pat);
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

        let init_type = node
            .init
            .as_ref()
            .and_then(|init| self.expr_known_type(&init.expr));
        let pat_type = if let Pat::Type(pat_type) = &node.pat {
            type_last_segment(&pat_type.ty)
        } else {
            init_type
        };

        if let Some(name) = pat_type {
            if let Pat::Type(pat_type) = &node.pat {
                self.record_local_type_for_pat(&pat_type.pat, name);
            } else {
                self.record_local_type_for_pat(&node.pat, name);
            }
        }
        self.add_secret_field_bindings(&node.pat);

        syn::visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Expr::Path(path) = &*node.left {
            if let Some(last) = path.path.segments.last() {
                let name = last.ident.to_string();
                if self.is_secret_expr(&node.right) {
                    self.secret_locals.insert(name.clone());
                }
                if let Some(ty) = self.expr_known_type(&node.right) {
                    self.local_types.insert(name, ty);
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

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let scrutinee_secret =
            self.is_secret_expr(&node.expr) || self.expr_has_secret_fields(&node.expr);
        for arm in &node.arms {
            let saved_locals = self.secret_locals.clone();
            let saved_types = self.local_types.clone();
            if scrutinee_secret {
                self.add_local(&arm.pat);
            }
            self.add_secret_field_bindings(&arm.pat);
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            self.visit_expr(&arm.body);
            self.secret_locals = saved_locals;
            self.local_types = saved_types;
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let saved_locals = self.secret_locals.clone();
        let saved_types = self.local_types.clone();
        if self.is_secret_expr(&node.expr) || self.expr_has_secret_fields(&node.expr) {
            self.add_local(&node.pat);
        }
        self.add_secret_field_bindings(&node.pat);
        self.visit_block(&node.body);
        self.secret_locals = saved_locals;
        self.local_types = saved_types;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);

        let saved_locals = self.secret_locals.clone();
        let saved_types = self.local_types.clone();
        self.add_cond_secret_field_bindings(&node.cond);
        self.visit_block(&node.then_branch);
        self.secret_locals = saved_locals;
        self.local_types = saved_types;

        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.visit_expr(&node.cond);

        let saved_locals = self.secret_locals.clone();
        let saved_types = self.local_types.clone();
        self.add_cond_secret_field_bindings(&node.cond);
        self.visit_block(&node.body);
        self.secret_locals = saved_locals;
        self.local_types = saved_types;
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

fn tokens_without_string_literals(tokens: &proc_macro2::TokenStream) -> String {
    let mut out = String::new();
    for tt in tokens.clone() {
        match tt {
            proc_macro2::TokenTree::Literal(_) => {}
            proc_macro2::TokenTree::Group(g) => {
                out.push_str(&tokens_without_string_literals(&g.stream()));
            }
            other => {
                out.push(' ');
                out.push_str(&other.to_string());
            }
        }
    }
    out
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

fn collect_return_types(file: &syn::File) -> HashMap<String, String> {
    let mut types = HashMap::new();

    for item in &file.items {
        match item {
            syn::Item::Fn(func) => {
                if let ReturnType::Type(_, ty) = &func.sig.output {
                    if let Some(name) = type_last_segment(ty) {
                        types.insert(func.sig.ident.to_string(), name);
                    }
                }
            }
            syn::Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(func) = impl_item {
                        if let ReturnType::Type(_, ty) = &func.sig.output {
                            if let Some(name) = type_last_segment(ty) {
                                types.insert(func.sig.ident.to_string(), name);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    types
}

fn secret_returning_names(
    return_types: &HashMap<String, String>,
    secret_types: &HashSet<String>,
) -> HashSet<String> {
    return_types
        .iter()
        .filter(|(_, ty)| secret_types.contains(*ty) || is_secret_like(ty))
        .map(|(name, _)| name.clone())
        .collect()
}

fn secret_returning_from_sigs(
    file: &syn::File,
    secret_types: &HashSet<String>,
    secret_fields: &HashMap<String, HashSet<String>>,
) -> HashSet<String> {
    let mut names = HashSet::new();

    for item in &file.items {
        match item {
            syn::Item::Fn(func) => {
                if let ReturnType::Type(_, ty) = &func.sig.output {
                    if is_secret_type_path(ty, secret_types)
                        || type_contains_secret_fields(ty, secret_fields, secret_types)
                    {
                        names.insert(func.sig.ident.to_string());
                    }
                }
            }
            syn::Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(func) = impl_item {
                        if let ReturnType::Type(_, ty) = &func.sig.output {
                            if is_secret_type_path(ty, secret_types)
                                || type_contains_secret_fields(ty, secret_fields, secret_types)
                            {
                                names.insert(func.sig.ident.to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    names
}

fn collect_exposing_functions(
    file: &syn::File,
    secret_types: &HashSet<String>,
    secret_fields: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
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
                    secret_fields,
                    return_types,
                    secret_returning,
                ) {
                    summaries.push(summary);
                }
            }
            syn::Item::Impl(imp) => {
                let self_is_secret = is_secret_type_path(&imp.self_ty, secret_types);
                let self_type = type_last_segment(&imp.self_ty);
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(func) = impl_item {
                        if let Some(summary) = summarize_function(
                            &func.sig,
                            &func.block,
                            self_is_secret,
                            secret_types,
                            secret_fields,
                            return_types,
                            secret_returning,
                        )
                        .or_else(|| {
                            summarize_method_with_self_type(
                                &func.sig,
                                &func.block,
                                self_is_secret,
                                self_type.clone(),
                                secret_types,
                                secret_fields,
                                return_types,
                                secret_returning,
                            )
                        }) {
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
    secret_fields: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
    secret_returning: &HashSet<String>,
) -> Option<FnSummary> {
    summarize_function_inner(
        sig,
        block,
        self_is_secret,
        None,
        secret_types,
        secret_fields,
        return_types,
        secret_returning,
    )
}

#[allow(clippy::too_many_arguments)]
fn summarize_method_with_self_type(
    sig: &syn::Signature,
    block: &syn::Block,
    self_is_secret: bool,
    self_type: Option<String>,
    secret_types: &HashSet<String>,
    secret_fields: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
    secret_returning: &HashSet<String>,
) -> Option<FnSummary> {
    summarize_function_inner(
        sig,
        block,
        self_is_secret,
        self_type,
        secret_types,
        secret_fields,
        return_types,
        secret_returning,
    )
}

#[allow(clippy::too_many_arguments)]
fn summarize_function_inner(
    sig: &syn::Signature,
    block: &syn::Block,
    self_is_secret: bool,
    self_type: Option<String>,
    secret_types: &HashSet<String>,
    secret_fields: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
    secret_returning: &HashSet<String>,
) -> Option<FnSummary> {
    let mut locals: HashSet<String> = HashSet::new();
    let mut local_types: HashMap<String, String> = HashMap::new();

    if self_is_secret {
        locals.insert("self".to_string());
    }
    if let Some(self_type) = self_type {
        local_types.insert("self".to_string(), self_type);
    }

    let mut has_typed_arg = false;
    for arg in &sig.inputs {
        match arg {
            syn::FnArg::Receiver(receiver) => {
                if let Type::Reference(reference) = receiver.ty.as_ref() {
                    if let Some(name) = type_last_segment(&reference.elem) {
                        local_types.insert("self".to_string(), name);
                        has_typed_arg = true;
                    }
                    if is_secret_type_path(&reference.elem, secret_types) {
                        locals.insert("self".to_string());
                    }
                } else {
                    if let Some(name) = type_last_segment(receiver.ty.as_ref()) {
                        local_types.insert("self".to_string(), name);
                        has_typed_arg = true;
                    }
                    if is_secret_type_path(receiver.ty.as_ref(), secret_types) {
                        locals.insert("self".to_string());
                    }
                }
            }
            syn::FnArg::Typed(pat_type) => {
                if let Some(name) = type_last_segment(&pat_type.ty) {
                    record_local_type_map(&pat_type.pat, name, &mut local_types);
                    has_typed_arg = true;
                }
                add_secret_field_bindings_to_locals(&pat_type.pat, secret_fields, &mut locals);
                if is_secret_type_path(&pat_type.ty, secret_types) {
                    add_pat_names(&pat_type.pat, &mut locals);
                }
            }
        }
    }

    // Allow analysis when there may be secret field access through typed params/self.
    if locals.is_empty() && !has_typed_arg {
        return None;
    }

    let mut collector = ExposureCollector {
        secret_types,
        secret_fields,
        return_types,
        secret_returning,
        locals,
        local_types,
        calls: Vec::new(),
        direct_exposure: false,
    };
    collector.visit_block(block);

    if collector.calls.is_empty() && !collector.direct_exposure {
        return None;
    }

    Some(FnSummary {
        name: sig.ident.to_string(),
        calls: collector.calls,
        direct_exposure: collector.direct_exposure,
    })
}

struct ExposureCollector<'a> {
    secret_types: &'a HashSet<String>,
    secret_fields: &'a HashMap<String, HashSet<String>>,
    return_types: &'a HashMap<String, String>,
    secret_returning: &'a HashSet<String>,
    locals: HashSet<String>,
    local_types: HashMap<String, String>,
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
            Expr::Try(expr_try) => self.is_secret_expr(&expr_try.expr),
            Expr::Await(expr_await) => self.is_secret_expr(&expr_await.base),
            Expr::Struct(expr_struct) => expr_struct.path.segments.last().is_some_and(|seg| {
                let name = seg.ident.to_string();
                self.secret_types.contains(&name)
                    || self.secret_fields.contains_key(&name)
                    || is_secret_like(&name)
            }),
            Expr::Tuple(tuple) => tuple
                .elems
                .iter()
                .any(|elem| self.is_secret_expr(elem) || self.expr_has_secret_fields(elem)),
            Expr::Array(array) => array
                .elems
                .iter()
                .any(|elem| self.is_secret_expr(elem) || self.expr_has_secret_fields(elem)),
            Expr::Repeat(repeat) => {
                self.is_secret_expr(&repeat.expr) || self.expr_has_secret_fields(&repeat.expr)
            }
            Expr::Call(call) => {
                self.is_secret_call(&call.func)
                    || (is_wrapper_constructor_call(&call.func)
                        && call.args.iter().any(|arg| {
                            self.is_secret_expr(arg) || self.expr_has_secret_fields(arg)
                        }))
            }
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                self.secret_returning.contains(&method)
                    || self.is_secret_expr(&call.receiver)
                    || (matches!(
                        method.as_str(),
                        "unwrap"
                            | "expect"
                            | "unwrap_or"
                            | "unwrap_or_else"
                            | "unwrap_or_default"
                            | "as_ref"
                            | "as_deref"
                            | "as_mut"
                            | "borrow"
                            | "borrow_mut"
                            | "deref"
                            | "deref_mut"
                            | "clone"
                            | "to_owned"
                            | "into_inner"
                            | "get_mut"
                            | "take"
                            | "into"
                            | "as_slice"
                            | "as_bytes"
                            | "to_vec"
                            | "iter"
                            | "first"
                            | "last"
                            | "get"
                    ) && (self.is_secret_expr(&call.receiver)
                        || self.expr_has_secret_fields(&call.receiver)))
            }
            Expr::Field(field) => self.is_secret_field(field),
            _ => false,
        }
    }

    fn expr_known_type(&self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Path(path) => path
                .path
                .segments
                .last()
                .and_then(|seg| self.local_types.get(&seg.ident.to_string()).cloned()),
            Expr::Reference(reference) => self.expr_known_type(&reference.expr),
            Expr::Paren(paren) => self.expr_known_type(&paren.expr),
            Expr::Cast(cast) => self.expr_known_type(&cast.expr),
            Expr::Try(expr_try) => self.expr_known_type(&expr_try.expr),
            Expr::Await(expr_await) => self.expr_known_type(&expr_await.base),
            Expr::Struct(expr_struct) => expr_struct
                .path
                .segments
                .last()
                .map(|seg| seg.ident.to_string()),
            Expr::Call(call) => {
                if let Expr::Path(func) = &*call.func {
                    func.path.segments.last().and_then(|seg| {
                        let name = seg.ident.to_string();
                        self.return_types.get(&name).cloned().or_else(|| {
                            if self.secret_types.contains(&name)
                                || self.secret_fields.contains_key(&name)
                                || is_secret_like(&name)
                            {
                                Some(name)
                            } else {
                                None
                            }
                        })
                    })
                } else {
                    None
                }
            }
            Expr::MethodCall(call) => self.return_types.get(&call.method.to_string()).cloned(),
            _ => None,
        }
    }

    fn expr_has_secret_fields(&self, expr: &Expr) -> bool {
        if let Some(ty) = self.expr_known_type(expr) {
            if self.secret_fields.contains_key(&ty) {
                return true;
            }
        }

        match expr {
            Expr::Field(field) => self.is_secret_field(field),
            Expr::Index(index) => self.expr_has_secret_fields(&index.expr),
            Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
                self.expr_has_secret_fields(&unary.expr)
            }
            Expr::If(expr_if) => {
                self.block_has_secret_fields(&expr_if.then_branch)
                    || expr_if
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, b)| self.expr_has_secret_fields(b))
            }
            Expr::Match(expr_match) => expr_match
                .arms
                .iter()
                .any(|arm| self.expr_has_secret_fields(&arm.body)),
            Expr::Block(expr_block) => self.block_has_secret_fields(&expr_block.block),
            Expr::Paren(paren) => self.expr_has_secret_fields(&paren.expr),
            Expr::Reference(reference) => self.expr_has_secret_fields(&reference.expr),
            Expr::Cast(cast) => self.expr_has_secret_fields(&cast.expr),
            Expr::Try(expr_try) => self.expr_has_secret_fields(&expr_try.expr),
            Expr::Await(expr_await) => self.expr_has_secret_fields(&expr_await.base),
            _ => false,
        }
    }

    fn block_has_secret_fields(&self, block: &syn::Block) -> bool {
        match block.stmts.last() {
            Some(syn::Stmt::Expr(expr, None)) => self.expr_has_secret_fields(expr),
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

    fn is_secret_field(&self, field: &syn::ExprField) -> bool {
        let field_name = member_name(&field.member);

        if let Some(name) = &field_name {
            if let Some(ty) = self.expr_known_type(&field.base) {
                if let Some(fields) = self.secret_fields.get(&ty) {
                    if fields.contains(name) {
                        return true;
                    }
                }
            }
        }

        self.is_secret_expr(&field.base)
    }

    fn is_secret_call(&self, func: &Expr) -> bool {
        let Expr::Path(path) = func else {
            return false;
        };
        let Some(last) = path.path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        self.secret_returning.contains(&name)
            || self.secret_types.contains(&name)
            || is_secret_like(&name)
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
                .any(|token| {
                    self.secret_types.contains(token)
                        || is_secret_like(token)
                        || self
                            .secret_fields
                            .values()
                            .any(|fields| fields.contains(token))
                        || self
                            .local_types
                            .get(token)
                            .is_some_and(|ty| self.secret_fields.contains_key(ty))
                })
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
            add_pat_names(&node.pat, &mut self.locals);
        }

        let init_type = node
            .init
            .as_ref()
            .and_then(|init| self.expr_known_type(&init.expr));
        let pat_type = if let Pat::Type(pat_type) = &node.pat {
            type_last_segment(&pat_type.ty)
        } else {
            init_type
        };

        if let Some(name) = pat_type {
            if let Pat::Type(pat_type) = &node.pat {
                record_local_type_map(&pat_type.pat, name, &mut self.local_types);
            } else {
                record_local_type_map(&node.pat, name, &mut self.local_types);
            }
        }
        add_secret_field_bindings_to_locals(&node.pat, self.secret_fields, &mut self.locals);

        syn::visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Expr::Path(path) = &*node.left {
            if let Some(last) = path.path.segments.last() {
                let name = last.ident.to_string();
                if self.is_secret_expr(&node.right) {
                    self.locals.insert(name.clone());
                }
                if let Some(ty) = self.expr_known_type(&node.right) {
                    self.local_types.insert(name, ty);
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
                    .filter(|(_, arg)| self.is_secret_expr(arg) || self.expr_has_secret_fields(arg))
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
        let receiver_carries =
            self.is_secret_expr(&node.receiver) || self.expr_has_secret_fields(&node.receiver);
        let arg_carries = node
            .args
            .iter()
            .any(|arg| self.is_secret_expr(arg) || self.expr_has_secret_fields(arg));

        let receiver_sink = self.is_secret_expr(&node.receiver)
            && matches!(
                method.as_str(),
                "to_string" | "to_owned" | "clone" | "serialize" | "send" | "into"
            );
        let arg_sink = node.args.iter().any(|arg| self.is_secret_expr(arg))
            && matches!(
                method.as_str(),
                "write" | "write_all" | "send" | "expect" | "unwrap" | "serialize" | "to_string"
            );
        if receiver_sink || arg_sink {
            self.direct_exposure = true;
        }

        if arg_carries || receiver_carries {
            let mut secret_indices: Vec<usize> = node
                .args
                .iter()
                .enumerate()
                .filter(|(_, arg)| self.is_secret_expr(arg) || self.expr_has_secret_fields(arg))
                .map(|(idx, _)| idx)
                .collect();
            if receiver_carries && secret_indices.is_empty() {
                secret_indices.push(0);
            }
            if !secret_indices.is_empty() {
                self.calls.push((method.clone(), secret_indices));
            }
        }

        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.visit_expr(&node.expr);
        let scrutinee_secret =
            self.is_secret_expr(&node.expr) || self.expr_has_secret_fields(&node.expr);
        for arm in &node.arms {
            let saved_locals = self.locals.clone();
            let saved_types = self.local_types.clone();
            if scrutinee_secret {
                add_pat_names(&arm.pat, &mut self.locals);
            }
            add_secret_field_bindings_to_locals(&arm.pat, self.secret_fields, &mut self.locals);
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            self.visit_expr(&arm.body);
            self.locals = saved_locals;
            self.local_types = saved_types;
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let saved_locals = self.locals.clone();
        let saved_types = self.local_types.clone();
        if self.is_secret_expr(&node.expr) || self.expr_has_secret_fields(&node.expr) {
            add_pat_names(&node.pat, &mut self.locals);
        }
        add_secret_field_bindings_to_locals(&node.pat, self.secret_fields, &mut self.locals);
        self.visit_block(&node.body);
        self.locals = saved_locals;
        self.local_types = saved_types;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);

        let saved_locals = self.locals.clone();
        let saved_types = self.local_types.clone();
        add_cond_secret_field_bindings_to_locals(
            &node.cond,
            self.secret_fields,
            &mut self.locals,
            self.return_types,
            self.secret_types,
            self.secret_returning,
            &self.local_types,
        );
        self.visit_block(&node.then_branch);
        self.locals = saved_locals;
        self.local_types = saved_types;

        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.visit_expr(&node.cond);

        let saved_locals = self.locals.clone();
        let saved_types = self.local_types.clone();
        add_cond_secret_field_bindings_to_locals(
            &node.cond,
            self.secret_fields,
            &mut self.locals,
            self.return_types,
            self.secret_types,
            self.secret_returning,
            &self.local_types,
        );
        self.visit_block(&node.body);
        self.locals = saved_locals;
        self.local_types = saved_types;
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

fn record_local_type_map(pat: &Pat, type_name: String, local_types: &mut HashMap<String, String>) {
    match pat {
        Pat::Ident(ident) => {
            local_types.insert(ident.ident.to_string(), type_name.clone());
            if let Some((_, subpat)) = &ident.subpat {
                record_local_type_map(subpat, type_name, local_types);
            }
        }
        Pat::Tuple(tuple) => {
            for element in &tuple.elems {
                record_local_type_map(element, type_name.clone(), local_types);
            }
        }
        Pat::Slice(slice) => {
            for element in &slice.elems {
                record_local_type_map(element, type_name.clone(), local_types);
            }
        }
        Pat::Type(pat_type) => record_local_type_map(&pat_type.pat, type_name, local_types),
        Pat::Reference(reference) => record_local_type_map(&reference.pat, type_name, local_types),
        Pat::Paren(paren) => record_local_type_map(&paren.pat, type_name, local_types),
        _ => {}
    }
}

fn add_pat_names(pat: &Pat, names: &mut HashSet<String>) {
    match pat {
        Pat::Ident(ident) => {
            names.insert(ident.ident.to_string());
            if let Some((_, subpat)) = &ident.subpat {
                add_pat_names(subpat, names);
            }
        }
        Pat::Tuple(tuple) => {
            for element in &tuple.elems {
                add_pat_names(element, names);
            }
        }
        Pat::TupleStruct(tuple) => {
            for element in &tuple.elems {
                add_pat_names(element, names);
            }
        }
        Pat::Struct(pat_struct) => {
            for field in &pat_struct.fields {
                add_pat_names(&field.pat, names);
            }
        }
        Pat::Slice(slice) => {
            for element in &slice.elems {
                add_pat_names(element, names);
            }
        }
        Pat::Type(pat_type) => add_pat_names(&pat_type.pat, names),
        Pat::Reference(reference) => add_pat_names(&reference.pat, names),
        Pat::Paren(paren) => add_pat_names(&paren.pat, names),
        _ => {}
    }
}

fn add_secret_field_bindings_to_locals(
    pat: &Pat,
    secret_fields_map: &HashMap<String, HashSet<String>>,
    locals: &mut HashSet<String>,
) {
    match pat {
        Pat::Ident(ident) => {
            if let Some((_, subpat)) = &ident.subpat {
                add_secret_field_bindings_to_locals(subpat, secret_fields_map, locals);
            }
        }
        Pat::Struct(pat_struct) => {
            let fields = pat_struct
                .path
                .segments
                .last()
                .and_then(|seg| secret_fields_map.get(&seg.ident.to_string()));
            for field in &pat_struct.fields {
                if let Some(name) = member_name(&field.member) {
                    if fields.is_some_and(|fs| fs.contains(&name)) {
                        add_pat_names(&field.pat, locals);
                    } else {
                        add_secret_field_bindings_to_locals(&field.pat, secret_fields_map, locals);
                    }
                } else {
                    add_secret_field_bindings_to_locals(&field.pat, secret_fields_map, locals);
                }
            }
        }
        Pat::Tuple(tuple) => {
            for elem in &tuple.elems {
                add_secret_field_bindings_to_locals(elem, secret_fields_map, locals);
            }
        }
        Pat::TupleStruct(tuple) => {
            for elem in &tuple.elems {
                add_secret_field_bindings_to_locals(elem, secret_fields_map, locals);
            }
        }
        Pat::Slice(slice) => {
            for elem in &slice.elems {
                add_secret_field_bindings_to_locals(elem, secret_fields_map, locals);
            }
        }
        Pat::Reference(reference) => {
            add_secret_field_bindings_to_locals(&reference.pat, secret_fields_map, locals)
        }
        Pat::Paren(paren) => {
            add_secret_field_bindings_to_locals(&paren.pat, secret_fields_map, locals)
        }
        Pat::Type(pat_type) => {
            add_secret_field_bindings_to_locals(&pat_type.pat, secret_fields_map, locals)
        }
        Pat::Or(pat_or) => {
            for case in &pat_or.cases {
                add_secret_field_bindings_to_locals(case, secret_fields_map, locals);
            }
        }
        _ => {}
    }
}

fn add_cond_secret_field_bindings_to_locals(
    expr: &Expr,
    secret_fields_map: &HashMap<String, HashSet<String>>,
    locals: &mut HashSet<String>,
    return_types: &HashMap<String, String>,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
    local_types: &HashMap<String, String>,
) {
    match expr {
        Expr::Let(expr_let) => {
            add_secret_field_bindings_to_locals(&expr_let.pat, secret_fields_map, locals);
            if exposure_expr_has_secret_fields(
                &expr_let.expr,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ) {
                add_pat_names(&expr_let.pat, locals);
            }
        }
        Expr::Binary(binary) if matches!(binary.op, syn::BinOp::And(_)) => {
            add_cond_secret_field_bindings_to_locals(
                &binary.left,
                secret_fields_map,
                locals,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            );
            add_cond_secret_field_bindings_to_locals(
                &binary.right,
                secret_fields_map,
                locals,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            );
        }
        Expr::Paren(paren) => add_cond_secret_field_bindings_to_locals(
            &paren.expr,
            secret_fields_map,
            locals,
            return_types,
            secret_types,
            secret_returning,
            local_types,
        ),
        Expr::Group(group) => add_cond_secret_field_bindings_to_locals(
            &group.expr,
            secret_fields_map,
            locals,
            return_types,
            secret_types,
            secret_returning,
            local_types,
        ),
        _ => {}
    }
}

fn exposure_expr_has_secret_fields(
    expr: &Expr,
    locals: &HashSet<String>,
    secret_fields_map: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
    local_types: &HashMap<String, String>,
) -> bool {
    exposure_expr_known_type(
        expr,
        local_types,
        return_types,
        secret_types,
        secret_fields_map,
    )
    .is_some_and(|ty| secret_fields_map.contains_key(&ty))
        || exposure_expr_is_secret_call(expr, secret_types, secret_returning)
        || exposure_is_secret_expr(expr, locals, secret_types, secret_returning)
        || match expr {
            Expr::If(expr_if) => {
                exposure_block_has_secret_fields_expr(
                    &expr_if.then_branch,
                    locals,
                    secret_fields_map,
                    return_types,
                    secret_types,
                    secret_returning,
                    local_types,
                ) || expr_if.else_branch.as_ref().is_some_and(|(_, b)| {
                    exposure_expr_has_secret_fields(
                        b,
                        locals,
                        secret_fields_map,
                        return_types,
                        secret_types,
                        secret_returning,
                        local_types,
                    )
                })
            }
            Expr::Match(expr_match) => expr_match.arms.iter().any(|arm| {
                exposure_expr_has_secret_fields(
                    &arm.body,
                    locals,
                    secret_fields_map,
                    return_types,
                    secret_types,
                    secret_returning,
                    local_types,
                )
            }),
            Expr::Block(expr_block) => exposure_block_has_secret_fields_expr(
                &expr_block.block,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            Expr::Paren(paren) => exposure_expr_has_secret_fields(
                &paren.expr,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            Expr::Reference(reference) => exposure_expr_has_secret_fields(
                &reference.expr,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            Expr::Cast(cast) => exposure_expr_has_secret_fields(
                &cast.expr,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            Expr::Try(expr_try) => exposure_expr_has_secret_fields(
                &expr_try.expr,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            Expr::Await(expr_await) => exposure_expr_has_secret_fields(
                &expr_await.base,
                locals,
                secret_fields_map,
                return_types,
                secret_types,
                secret_returning,
                local_types,
            ),
            _ => false,
        }
}

fn exposure_expr_known_type(
    expr: &Expr,
    local_types: &HashMap<String, String>,
    return_types: &HashMap<String, String>,
    secret_types: &HashSet<String>,
    secret_fields_map: &HashMap<String, HashSet<String>>,
) -> Option<String> {
    match expr {
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .and_then(|seg| local_types.get(&seg.ident.to_string()).cloned()),
        Expr::Reference(reference) => exposure_expr_known_type(
            &reference.expr,
            local_types,
            return_types,
            secret_types,
            secret_fields_map,
        ),
        Expr::Paren(paren) => exposure_expr_known_type(
            &paren.expr,
            local_types,
            return_types,
            secret_types,
            secret_fields_map,
        ),
        Expr::Cast(cast) => exposure_expr_known_type(
            &cast.expr,
            local_types,
            return_types,
            secret_types,
            secret_fields_map,
        ),
        Expr::Try(expr_try) => exposure_expr_known_type(
            &expr_try.expr,
            local_types,
            return_types,
            secret_types,
            secret_fields_map,
        ),
        Expr::Await(expr_await) => exposure_expr_known_type(
            &expr_await.base,
            local_types,
            return_types,
            secret_types,
            secret_fields_map,
        ),
        Expr::Struct(expr_struct) => expr_struct
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string()),
        Expr::Call(call) => {
            if let Expr::Path(func) = &*call.func {
                func.path.segments.last().and_then(|seg| {
                    let name = seg.ident.to_string();
                    return_types.get(&name).cloned().or_else(|| {
                        if secret_types.contains(&name)
                            || secret_fields_map.contains_key(&name)
                            || is_secret_like(&name)
                        {
                            Some(name)
                        } else {
                            None
                        }
                    })
                })
            } else {
                None
            }
        }
        Expr::MethodCall(call) => return_types.get(&call.method.to_string()).cloned(),
        _ => None,
    }
}

fn exposure_expr_is_secret_call(
    func: &Expr,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
) -> bool {
    let Expr::Path(path) = func else {
        return false;
    };
    let Some(last) = path.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    secret_returning.contains(&name) || secret_types.contains(&name) || is_secret_like(&name)
}

fn exposure_is_secret_expr(
    expr: &Expr,
    locals: &HashSet<String>,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
) -> bool {
    match expr {
        Expr::Path(path) => path.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            locals.contains(&name) || secret_types.contains(&name) || is_secret_like(&name)
        }),
        Expr::Reference(reference) => {
            exposure_is_secret_expr(&reference.expr, locals, secret_types, secret_returning)
        }
        Expr::Cast(cast) => {
            exposure_is_secret_expr(&cast.expr, locals, secret_types, secret_returning)
        }
        Expr::Paren(paren) => {
            exposure_is_secret_expr(&paren.expr, locals, secret_types, secret_returning)
        }
        Expr::Try(expr_try) => {
            exposure_is_secret_expr(&expr_try.expr, locals, secret_types, secret_returning)
        }
        Expr::Await(expr_await) => {
            exposure_is_secret_expr(&expr_await.base, locals, secret_types, secret_returning)
        }
        Expr::Struct(expr_struct) => expr_struct.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            secret_types.contains(&name) || is_secret_like(&name)
        }),
        Expr::Tuple(tuple) => tuple
            .elems
            .iter()
            .any(|elem| exposure_is_secret_expr(elem, locals, secret_types, secret_returning)),
        Expr::Array(array) => array
            .elems
            .iter()
            .any(|elem| exposure_is_secret_expr(elem, locals, secret_types, secret_returning)),
        Expr::Repeat(repeat) => {
            exposure_is_secret_expr(&repeat.expr, locals, secret_types, secret_returning)
        }
        Expr::Index(index) => {
            exposure_is_secret_expr(&index.expr, locals, secret_types, secret_returning)
        }
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            exposure_is_secret_expr(&unary.expr, locals, secret_types, secret_returning)
        }
        Expr::Call(call) => {
            exposure_expr_is_secret_call(&call.func, secret_types, secret_returning)
                || (is_wrapper_constructor_call(&call.func)
                    && call.args.iter().any(|arg| {
                        exposure_is_secret_expr(arg, locals, secret_types, secret_returning)
                    }))
        }
        Expr::MethodCall(call) => {
            let method = call.method.to_string();
            secret_returning.contains(&method)
                || exposure_is_secret_expr(&call.receiver, locals, secret_types, secret_returning)
                || (matches!(
                    method.as_str(),
                    "unwrap"
                        | "expect"
                        | "unwrap_or"
                        | "unwrap_or_else"
                        | "unwrap_or_default"
                        | "as_ref"
                        | "as_deref"
                        | "as_mut"
                        | "borrow"
                        | "borrow_mut"
                        | "deref"
                        | "deref_mut"
                        | "clone"
                        | "to_owned"
                        | "into_inner"
                        | "get_mut"
                        | "take"
                        | "into"
                        | "as_slice"
                        | "as_bytes"
                        | "to_vec"
                        | "iter"
                        | "first"
                        | "last"
                        | "get"
                ) && exposure_is_secret_expr(
                    &call.receiver,
                    locals,
                    secret_types,
                    secret_returning,
                ))
        }
        Expr::Field(field) => {
            exposure_is_secret_expr(&field.base, locals, secret_types, secret_returning)
        }
        Expr::If(expr_if) => {
            exposure_block_returns_secret_expr(
                &expr_if.then_branch,
                locals,
                secret_types,
                secret_returning,
            ) || expr_if.else_branch.as_ref().is_some_and(|(_, b)| {
                exposure_is_secret_expr(b, locals, secret_types, secret_returning)
            })
        }
        Expr::Match(expr_match) => expr_match
            .arms
            .iter()
            .any(|arm| exposure_is_secret_expr(&arm.body, locals, secret_types, secret_returning)),
        Expr::Block(expr_block) => exposure_block_returns_secret_expr(
            &expr_block.block,
            locals,
            secret_types,
            secret_returning,
        ),
        _ => false,
    }
}

fn exposure_block_returns_secret_expr(
    block: &syn::Block,
    locals: &HashSet<String>,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
) -> bool {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(expr, None)) => {
            exposure_is_secret_expr(expr, locals, secret_types, secret_returning)
        }
        _ => false,
    }
}

fn exposure_block_has_secret_fields_expr(
    block: &syn::Block,
    locals: &HashSet<String>,
    secret_fields_map: &HashMap<String, HashSet<String>>,
    return_types: &HashMap<String, String>,
    secret_types: &HashSet<String>,
    secret_returning: &HashSet<String>,
    local_types: &HashMap<String, String>,
) -> bool {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(expr, None)) => exposure_expr_has_secret_fields(
            expr,
            locals,
            secret_fields_map,
            return_types,
            secret_types,
            secret_returning,
            local_types,
        ),
        _ => false,
    }
}

fn type_contains_secret_fields(
    ty: &Type,
    secret_fields: &HashMap<String, HashSet<String>>,
    secret_types: &HashSet<String>,
) -> bool {
    match ty {
        Type::Reference(reference) => {
            type_contains_secret_fields(&reference.elem, secret_fields, secret_types)
        }
        Type::Paren(paren) => type_contains_secret_fields(&paren.elem, secret_fields, secret_types),
        Type::Group(group) => type_contains_secret_fields(&group.elem, secret_fields, secret_types),
        Type::Tuple(tuple) => tuple.elems.iter().any(|elem| {
            type_contains_secret_fields(elem, secret_fields, secret_types)
                || is_secret_type_path(elem, secret_types)
        }),
        Type::Path(type_path) => {
            let Some(last) = type_path.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            if secret_fields.contains_key(&name) {
                return true;
            }
            if matches!(
                name.as_str(),
                "Option"
                    | "Result"
                    | "Box"
                    | "Arc"
                    | "Rc"
                    | "Cow"
                    | "Pin"
                    | "Mutex"
                    | "RwLock"
                    | "RefCell"
                    | "Vec"
                    | "Slice"
            ) {
                if let syn::PathArguments::AngleBracketed(args) = &last.arguments {
                    return args.args.iter().any(|arg| match arg {
                        syn::GenericArgument::Type(inner) => {
                            type_contains_secret_fields(inner, secret_fields, secret_types)
                                || is_secret_type_path(inner, secret_types)
                        }
                        _ => false,
                    });
                }
            }
            false
        }
        _ => false,
    }
}

fn is_wrapper_constructor_call(func: &Expr) -> bool {
    let Expr::Path(path) = func else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|seg| matches!(seg.ident.to_string().as_str(), "Some" | "Ok" | "Err"))
}

fn is_secret_type_path(ty: &Type, secret_types: &HashSet<String>) -> bool {
    match ty {
        Type::Reference(reference) => is_secret_type_path(&reference.elem, secret_types),
        Type::Paren(paren) => is_secret_type_path(&paren.elem, secret_types),
        Type::Group(group) => is_secret_type_path(&group.elem, secret_types),
        Type::Tuple(tuple) => tuple
            .elems
            .iter()
            .any(|elem| is_secret_type_path(elem, secret_types)),
        Type::Path(type_path) => {
            let Some(last) = type_path.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            if secret_types.contains(&name) || is_secret_like(&name) {
                return true;
            }
            if matches!(
                name.as_str(),
                "Option"
                    | "Result"
                    | "Box"
                    | "Arc"
                    | "Rc"
                    | "Cow"
                    | "Pin"
                    | "Mutex"
                    | "RwLock"
                    | "RefCell"
                    | "Vec"
                    | "Slice"
            ) {
                if let syn::PathArguments::AngleBracketed(args) = &last.arguments {
                    return args.args.iter().any(|arg| {
                        matches!(arg, syn::GenericArgument::Type(inner) if is_secret_type_path(inner, secret_types))
                    });
                }
            }
            false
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
