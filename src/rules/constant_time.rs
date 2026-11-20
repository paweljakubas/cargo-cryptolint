use std::collections::HashSet;

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{BinOp, Expr, FnArg, Local, Pat, PatType, Type};

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::Rule;
use crate::span::{location_and_snippet, span_text};

pub static CONSTANT_TIME: ConstantTime = ConstantTime;

pub struct ConstantTime;

impl Rule for ConstantTime {
    fn id(&self) -> &'static str {
        "secret-lifecycle/constant-time"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn confidence(&self) -> Confidence {
        Confidence::Medium
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = ConstantTimeVisitor {
            context,
            findings,
            secret_locals: HashSet::new(),
            self_is_secret: false,
            occurrences: std::collections::HashMap::new(),
        };
        visitor.visit_file(context.ast);
    }
}

struct ConstantTimeVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    secret_locals: HashSet<String>,
    self_is_secret: bool,
    occurrences: std::collections::HashMap<(String, String), usize>,
}

impl<'a, 'ast> ConstantTimeVisitor<'a, 'ast> {
    fn is_secret_type(ty: &Type) -> bool {
        match ty {
            Type::Reference(reference) => Self::is_secret_type(&reference.elem),
            Type::Paren(paren) => Self::is_secret_type(&paren.elem),
            Type::Group(group) => Self::is_secret_type(&group.elem),
            Type::Path(type_path) => {
                let Some(last) = type_path.path.segments.last() else {
                    return false;
                };
                is_secret_like(&last.ident.to_string())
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
            Expr::Index(index) => self.is_secret_expr(&index.expr),
            Expr::Field(field) => self.is_secret_expr(&field.base),
            _ => false,
        }
    }

    fn is_secret_path(&self, path: &syn::Path) -> bool {
        let Some(last) = path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        (name == "self" && self.self_is_secret) || self.secret_locals.contains(&name)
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
            Pat::Type(pat_type) if Self::is_secret_type(&pat_type.ty) => {
                self.add_local(&pat_type.pat);
            }
            Pat::Type(_) | _ => {}
        }
    }

    fn emit(&mut self, span: Span, sink: &str) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let mut normalized = normalize_snippet(span_text(self.context.source, span));
        if normalized.is_empty() {
            normalized = normalize_snippet(&snippet);
        }

        let item_path = "<file>".to_string();
        let occurrence = {
            let key = (item_path.clone(), normalized.clone());
            let value = self.occurrences.entry(key).or_insert(0);
            *value += 1;
            *value
        };

        let fp = fingerprint(
            "secret-lifecycle/constant-time",
            self.context.package,
            self.context.path,
            &item_path,
            &normalized,
            occurrence,
        );

        self.findings.push(Finding {
            rule_id: "secret-lifecycle/constant-time".to_string(),
            severity: Severity::Warn,
            confidence: Confidence::Medium,
            message: format!("Non-constant-time operation on secret material: {sink}"),
            attack:
                "Comparing, branching on, or ordering secret material using standard operators \
                     can leak information through timing side-channels."
                    .to_string(),
            help: "Use constant-time comparison crates such as `subtle` (ConstantTimeEq) or \
                   `constant_time_eq` instead of `==`, `!=`, `cmp`, or `if` on secrets."
                .to_string(),
            references: vec!["CWE-208".to_string(), "CWE-327".to_string()],
            location,
            snippet,
            fingerprint: fp,
            ..Finding::default()
        });
    }

    fn check_assert_macro(&mut self, mac: &syn::Macro, span: proc_macro2::Span) {
        let Some(last) = mac.path.segments.last() else {
            return;
        };

        let name = last.ident.to_string();
        if matches!(
            name.as_str(),
            "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne"
        ) && tokens_contain_secret(&mac.tokens, &self.secret_locals)
        {
            self.emit(span, &format!("{name}! macro compares secrets"));
        }
    }
}

impl<'ast> Visit<'ast> for ConstantTimeVisitor<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved = self.secret_locals.clone();
        self.secret_locals.clear();

        for arg in &node.sig.inputs {
            if let FnArg::Typed(PatType { pat, ty, .. }) = arg {
                if Self::is_secret_type(ty) {
                    self.add_local(pat);
                }
            }
        }

        syn::visit::visit_item_fn(self, node);
        self.secret_locals = saved;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let saved_self = self.self_is_secret;
        self.self_is_secret = Self::is_secret_type(&node.self_ty);
        syn::visit::visit_item_impl(self, node);
        self.self_is_secret = saved_self;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let saved = self.secret_locals.clone();
        self.secret_locals.clear();

        if self.self_is_secret {
            self.secret_locals.insert("self".to_string());
        }

        for arg in &node.sig.inputs {
            match arg {
                FnArg::Receiver(receiver) => {
                    let typed_secret_self = if let Type::Reference(reference) = receiver.ty.as_ref()
                    {
                        Self::is_secret_type(&reference.elem)
                    } else {
                        Self::is_secret_type(receiver.ty.as_ref())
                    };
                    if typed_secret_self || self.self_is_secret {
                        self.secret_locals.insert("self".to_string());
                    }
                }
                FnArg::Typed(PatType { pat, ty, .. }) => {
                    if Self::is_secret_type(ty) {
                        self.add_local(pat);
                    }
                }
            }
        }

        syn::visit::visit_impl_item_fn(self, node);
        self.secret_locals = saved;
    }

    fn visit_local(&mut self, node: &'ast Local) {
        let is_secret_ty =
            matches!(&node.pat, Pat::Type(pat_type) if Self::is_secret_type(&pat_type.ty));
        let is_secret_init = node
            .init
            .as_ref()
            .is_some_and(|init| self.is_secret_expr(&init.expr));

        if is_secret_ty || is_secret_init {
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

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        ) && (self.is_secret_expr(&node.left) || self.is_secret_expr(&node.right))
        {
            let op_label = match node.op {
                BinOp::Eq(_) => "==",
                BinOp::Ne(_) => "!=",
                BinOp::Lt(_) => "<",
                BinOp::Le(_) => "<=",
                BinOp::Gt(_) => ">",
                BinOp::Ge(_) => ">=",
                _ => "comparison",
            };
            self.emit(node.span(), &format!("{op_label} comparison"));
        }
        syn::visit::visit_expr_binary(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.is_secret_expr(&node.cond) {
            self.emit(node.cond.span(), "branch on secret");
        }
        syn::visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if self.is_secret_expr(&node.expr) {
            self.emit(node.expr.span(), "match on secret");
        }
        syn::visit::visit_expr_match(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let receiver_secret = self.is_secret_expr(&node.receiver);
        let arg_secret = node.args.iter().any(|arg| self.is_secret_expr(arg));
        let is_secret_comparison = match method.as_str() {
            "eq" | "ne" | "cmp" | "partial_cmp" => receiver_secret || arg_secret,
            "min" | "max" | "clamp" => receiver_secret,
            _ => false,
        };

        if is_secret_comparison {
            self.emit(node.span(), &format!(".{method}() on secret"));
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.check_assert_macro(&node.mac, node.span());
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.check_assert_macro(&node.mac, node.span());
        syn::visit::visit_stmt_macro(self, node);
    }
}

fn tokens_contain_secret(
    tokens: &proc_macro2::TokenStream,
    secret_locals: &HashSet<String>,
) -> bool {
    let text = tokens.to_string();
    text.split(|character: char| !character.is_alphanumeric() && character != '_')
        .any(|part| secret_locals.contains(part))
}

fn is_secret_like(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("secret")
        || lower.contains("privatekey")
        || lower.contains("privkey")
        || lower.contains("password")
        || lower.contains("seed")
        || lower.contains("mnemonic")
        || lower.contains("key") && !lower.contains("keyring") && !lower.contains("monkey")
}
