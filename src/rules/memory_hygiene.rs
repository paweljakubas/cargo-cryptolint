use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::context::FileContext;
use crate::finding::{Confidence, Finding, Severity};
use crate::fingerprint::{fingerprint, normalize_snippet};
use crate::rules::{NodeInterest, Rule};
use crate::span::{location_and_snippet, span_text};

pub static STATIC_SECRET: StaticSecret = StaticSecret;
pub static SECRET_FORGOTTEN: SecretForgotten = SecretForgotten;
pub static SECRET_TO_GROWABLE_BUFFER: SecretToGrowableBuffer = SecretToGrowableBuffer;
pub static SECRET_CLEAR_FALLACY: SecretClearFallacy = SecretClearFallacy;
pub static SECRET_LEAKED: SecretLeaked = SecretLeaked;
pub static UNSAFE_SECRET_BOUNDARY: UnsafeSecretBoundary = UnsafeSecretBoundary;
pub static SECRET_RAW_POINTER: SecretRawPointer = SecretRawPointer;
pub static MANUAL_ZEROIZE_RAW_PTR: ManualZeroizeRawPtr = ManualZeroizeRawPtr;

pub struct StaticSecret;
pub struct SecretForgotten;
pub struct SecretToGrowableBuffer;
pub struct SecretClearFallacy;
pub struct SecretLeaked;
pub struct UnsafeSecretBoundary;
pub struct SecretRawPointer;
pub struct ManualZeroizeRawPtr;

impl Rule for StaticSecret {
    fn id(&self) -> &str {
        "memory-hygiene/static-secret"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[
            NodeInterest::Local, // static/const items are visited through item paths
            NodeInterest::Any,
        ])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::StaticSecret);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SecretForgotten {
    fn id(&self) -> &str {
        "memory-hygiene/secret-forgotten"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall, NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::SecretForgotten);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SecretToGrowableBuffer {
    fn id(&self) -> &'static str {
        "memory-hygiene/secret-to-growable-buffer"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall, NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor =
            MemoryHygieneVisitor::new(context, findings, Check::SecretToGrowableBuffer);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SecretClearFallacy {
    fn id(&self) -> &'static str {
        "memory-hygiene/secret-clear-fallacy"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::SecretClearFallacy);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SecretLeaked {
    fn id(&self) -> &'static str {
        "memory-hygiene/secret-leaked"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::SecretLeaked);
        visitor.visit_file(context.ast);
    }
}

impl Rule for UnsafeSecretBoundary {
    fn id(&self) -> &'static str {
        "memory-hygiene/unsafe-secret-boundary"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::Any])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::UnsafeSecretBoundary);
        visitor.visit_file(context.ast);
    }
}

impl Rule for SecretRawPointer {
    fn id(&self) -> &str {
        "memory-hygiene/secret-raw-pointer"
    }

    fn default_severity(&self) -> Severity {
        Severity::Warn
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall, NodeInterest::ExprMethodCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::SecretRawPointer);
        visitor.visit_file(context.ast);
    }
}

impl Rule for ManualZeroizeRawPtr {
    fn id(&self) -> &str {
        "memory-hygiene/manual-zeroize-raw-ptr"
    }

    fn default_severity(&self) -> Severity {
        Severity::Info
    }

    fn confidence(&self) -> Confidence {
        Confidence::Low
    }

    fn interests(&self) -> std::borrow::Cow<'static, [NodeInterest]> {
        std::borrow::Cow::Borrowed(&[NodeInterest::ExprCall])
    }

    fn check(&self, context: &FileContext<'_>, findings: &mut Vec<Finding>) {
        let mut visitor = MemoryHygieneVisitor::new(context, findings, Check::ManualZeroizeRawPtr);
        visitor.visit_file(context.ast);
    }
}

#[derive(Clone, Copy)]
enum Check {
    StaticSecret,
    SecretForgotten,
    SecretToGrowableBuffer,
    SecretClearFallacy,
    SecretLeaked,
    UnsafeSecretBoundary,
    SecretRawPointer,
    ManualZeroizeRawPtr,
}

impl Check {
    fn rule_id(self) -> &'static str {
        match self {
            Check::StaticSecret => "memory-hygiene/static-secret",
            Check::SecretForgotten => "memory-hygiene/secret-forgotten",
            Check::SecretToGrowableBuffer => "memory-hygiene/secret-to-growable-buffer",
            Check::SecretClearFallacy => "memory-hygiene/secret-clear-fallacy",
            Check::SecretLeaked => "memory-hygiene/secret-leaked",
            Check::UnsafeSecretBoundary => "memory-hygiene/unsafe-secret-boundary",
            Check::SecretRawPointer => "memory-hygiene/secret-raw-pointer",
            Check::ManualZeroizeRawPtr => "memory-hygiene/manual-zeroize-raw-ptr",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Check::StaticSecret => {
                "Static or const secret-like value has global lifetime and may linger in memory"
            }
            Check::SecretForgotten => {
                "Secret-like value is deliberately leaked with mem::forget or ManuallyDrop"
            }
            Check::SecretToGrowableBuffer => {
                "Secret-like value is converted to a growable buffer (Vec/String); capacity may retain extra secret bytes"
            }
            Check::SecretClearFallacy => {
                "Calling clear/resize/truncate/shrink_to_fit on a secret container does not zeroize allocated capacity"
            }
            Check::SecretLeaked => {
                "Secret-like value is permanently leaked with Box::leak or Box::into_raw"
            }
            Check::UnsafeSecretBoundary => {
                "Unsafe block references a secret-like variable, bypassing Rust's safety checks"
            }
            Check::SecretRawPointer => {
                "Secret-like value is exposed through a raw pointer; unsafe code may copy or leak it"
            }
            Check::ManualZeroizeRawPtr => {
                "Manual zeroization through raw pointers is error-prone and may be optimized away"
            }
        }
    }

    fn attack(self) -> &'static str {
        match self {
            Check::StaticSecret => {
                "Global secret values live for the entire process lifetime and can appear in memory dumps, core files, or debugger snapshots."
            }
            Check::SecretForgotten => {
                "Preventing Drop from running keeps secret material in memory indefinitely, defeating zeroization and increasing leak risk."
            }
            Check::SecretToGrowableBuffer => {
                "Vec and String can over-allocate and retain spare capacity, leaving secret bytes in memory beyond the logical length."
            }
            Check::SecretClearFallacy => {
                "clear(), truncate(0), or resize(0) only change logical length; the underlying allocation still contains secret bytes."
            }
            Check::SecretLeaked => {
                "Leaking a Box permanently gives up ownership, so the secret can never be zeroized and may remain readable forever."
            }
            Check::UnsafeSecretBoundary => {
                "Unsafe blocks can copy, transmute, or expose secret bytes without Rust's borrow or aliasing protections."
            }
            Check::SecretRawPointer => {
                "Raw pointers bypass Rust's ownership and aliasing rules, making it easy to accidentally copy, leak, or expose secret bytes."
            }
            Check::ManualZeroizeRawPtr => {
                "Compilers may remove naive manual zeroization as a dead store; raw-pointer zeroing is also easy to get wrong across reallocations or copies."
            }
        }
    }

    fn help(self) -> &'static str {
        match self {
            Check::StaticSecret => {
                "Avoid static/const secret material; load secrets at runtime and clear them promptly with zeroize."
            }
            Check::SecretForgotten => {
                "Do not suppress Drop for secret types; use ZeroizeOnDrop or an explicit zeroize() call instead."
            }
            Check::SecretToGrowableBuffer => {
                "Keep secrets in fixed-size arrays or specialized secret containers; avoid Vec/String for key material."
            }
            Check::SecretClearFallacy => {
                "Use zeroize::Zeroize or a SecretVec that securely wipes its allocation; do not rely on clear()/truncate()/resize(0)."
            }
            Check::SecretLeaked => {
                "Never leak secret containers; use scoped secret types and zeroize before dropping."
            }
            Check::UnsafeSecretBoundary => {
                "Minimize unsafe blocks touching secrets; audit every unsafe secret access for copies, transmutes, or FFI leaks."
            }
            Check::SecretRawPointer => {
                "Minimize unsafe boundaries around secrets; if unavoidable, ensure the pointer is not copied or returned."
            }
            Check::ManualZeroizeRawPtr => {
                "Use the zeroize crate (Zeroize / ZeroizeOnDrop) which provides compiler barriers and audited clearing."
            }
        }
    }

    fn references(self) -> &'static [&'static str] {
        match self {
            Check::StaticSecret => &["CWE-316", "CWE-497"],
            Check::SecretForgotten => &["CWE-316", "CWE-459"],
            Check::SecretToGrowableBuffer => &["CWE-316", "CWE-312"],
            Check::SecretClearFallacy => &["CWE-316", "CWE-312"],
            Check::SecretLeaked => &["CWE-316", "CWE-401"],
            Check::UnsafeSecretBoundary => &["CWE-316", "CWE-119"],
            Check::SecretRawPointer => &["CWE-316", "CWE-822"],
            Check::ManualZeroizeRawPtr => &["CWE-316"],
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            Check::StaticSecret => Confidence::Medium,
            Check::SecretForgotten => Confidence::Medium,
            Check::SecretToGrowableBuffer => Confidence::Medium,
            Check::SecretClearFallacy => Confidence::Medium,
            Check::SecretLeaked => Confidence::Medium,
            Check::UnsafeSecretBoundary => Confidence::Low,
            Check::SecretRawPointer => Confidence::Medium,
            Check::ManualZeroizeRawPtr => Confidence::Low,
        }
    }

    fn default_severity(self) -> Severity {
        match self {
            Check::StaticSecret => Severity::Warn,
            Check::SecretForgotten => Severity::Warn,
            Check::SecretToGrowableBuffer => Severity::Warn,
            Check::SecretClearFallacy => Severity::Warn,
            Check::SecretLeaked => Severity::Warn,
            Check::UnsafeSecretBoundary => Severity::Warn,
            Check::SecretRawPointer => Severity::Warn,
            Check::ManualZeroizeRawPtr => Severity::Info,
        }
    }
}

struct MemoryHygieneVisitor<'a, 'ast> {
    context: &'a FileContext<'ast>,
    findings: &'a mut Vec<Finding>,
    check: Check,
}

impl<'a, 'ast> MemoryHygieneVisitor<'a, 'ast> {
    fn new(context: &'a FileContext<'ast>, findings: &'a mut Vec<Finding>, check: Check) -> Self {
        Self {
            context,
            findings,
            check,
        }
    }

    fn emit(&mut self, span: proc_macro2::Span) {
        let Some((location, snippet)) =
            location_and_snippet(self.context.source, span, self.context.path)
        else {
            return;
        };

        let normalized = normalize_snippet(span_text(self.context.source, span));
        let fingerprint = fingerprint(
            self.check.rule_id(),
            self.context.package,
            self.context.path,
            "<memory-hygiene>",
            &normalized,
            1,
        );

        self.findings.push(Finding {
            rule_id: self.check.rule_id().to_string(),
            severity: self.check.default_severity(),
            confidence: self.check.confidence(),
            message: self.check.message().to_string(),
            attack: self.check.attack().to_string(),
            help: self.check.help().to_string(),
            references: self
                .check
                .references()
                .iter()
                .map(|&r| r.to_string())
                .collect(),
            location,
            snippet,
            fingerprint,
            ..Default::default()
        });
    }

    fn check_static_secret(&mut self, node: &syn::ItemStatic) {
        if is_rule_singleton_static(&node.ty, &node.expr) {
            return;
        }
        if !is_secret_like(&node.ident.to_string()) && !type_path_is_secret_like(&node.ty) {
            return;
        }
        self.emit(node.span());
    }

    fn check_const_secret(&mut self, node: &syn::ItemConst) {
        if is_rule_singleton_static(&node.ty, &node.expr) {
            return;
        }
        if !is_secret_like(&node.ident.to_string()) && !type_path_is_secret_like(&node.ty) {
            return;
        }
        self.emit(node.span());
    }

    fn check_call(&mut self, node: &syn::ExprCall) {
        match self.check {
            Check::SecretForgotten => self.check_forget_call(node),
            Check::SecretToGrowableBuffer => self.check_buffer_conversion_call(node),
            Check::SecretLeaked => self.check_leak_call(node),
            Check::SecretRawPointer => self.check_raw_boundary_call(node),
            Check::ManualZeroizeRawPtr => self.check_manual_zeroize_call(node),
            _ => {}
        }
    }

    fn check_method_call(&mut self, node: &syn::ExprMethodCall) {
        match self.check {
            Check::SecretForgotten => self.check_forget_method(node),
            Check::SecretToGrowableBuffer => self.check_buffer_conversion_method(node),
            Check::SecretClearFallacy => self.check_clear_fallacy_method(node),
            Check::SecretRawPointer => self.check_raw_pointer_method(node),
            _ => {}
        }
    }

    fn check_forget_call(&mut self, node: &syn::ExprCall) {
        let Some(path) = call_path(&node.func) else {
            return;
        };
        let is_forget = path
            .segments
            .last()
            .map(|s| s.ident == "forget")
            .unwrap_or(false);
        let is_manually_drop_new = path.segments.iter().any(|s| s.ident == "ManuallyDrop")
            && path
                .segments
                .last()
                .map(|s| s.ident == "new" || s.ident == "drop")
                .unwrap_or(false);
        if !is_forget && !is_manually_drop_new {
            return;
        }
        if node.args.iter().any(expr_is_secret_like) {
            self.emit(node.span());
        }
    }

    fn check_forget_method(&mut self, node: &syn::ExprMethodCall) {
        if node.method != "forget" {
            return;
        }
        if expr_is_secret_like(&node.receiver) {
            self.emit(node.span());
        }
    }

    fn check_buffer_conversion_call(&mut self, node: &syn::ExprCall) {
        let Some(path) = call_path(&node.func) else {
            return;
        };
        let is_vec_or_string_conversion = path
            .segments
            .first()
            .map(|s| s.ident == "Vec" || s.ident == "String")
            .unwrap_or(false)
            && path.segments.iter().any(|s| s.ident == "from");
        if !is_vec_or_string_conversion {
            return;
        }
        if node.args.iter().any(expr_is_secret_like) {
            self.emit(node.span());
        }
    }

    fn check_buffer_conversion_method(&mut self, node: &syn::ExprMethodCall) {
        let methods: &[&str] = &["to_vec", "to_string", "into_bytes", "into_string"];
        if !methods.iter().any(|m| node.method == *m) {
            return;
        }
        if expr_is_secret_like(&node.receiver) {
            self.emit(node.span());
        }
    }

    fn check_clear_fallacy_method(&mut self, node: &syn::ExprMethodCall) {
        let clears = ["clear", "shrink_to_fit", "truncate"];
        let is_clear = clears.iter().any(|m| node.method == *m);
        let is_resize_to_zero =
            node.method == "resize" && node.args.first().is_some_and(is_zero_literal);
        if !is_clear && !is_resize_to_zero {
            return;
        }
        if expr_is_secret_like(&node.receiver) {
            self.emit(node.span());
        }
    }

    fn check_leak_call(&mut self, node: &syn::ExprCall) {
        let Some(path) = call_path(&node.func) else {
            return;
        };
        let is_box_leak = path
            .segments
            .first()
            .map(|s| s.ident == "Box")
            .unwrap_or(false)
            && path
                .segments
                .last()
                .map(|s| s.ident == "leak" || s.ident == "into_raw")
                .unwrap_or(false);
        if !is_box_leak {
            return;
        }
        if node.args.iter().any(expr_is_secret_like) {
            self.emit(node.span());
        }
    }

    fn check_raw_boundary_call(&mut self, node: &syn::ExprCall) {
        let Some(path) = call_path(&node.func) else {
            return;
        };
        let is_from_raw_parts = path
            .segments
            .iter()
            .any(|s| s.ident == "from_raw_parts" || s.ident == "from_raw_parts_mut");
        if !is_from_raw_parts {
            return;
        }
        if node.args.iter().any(expr_is_secret_like) {
            self.emit(node.span());
        }
    }

    fn check_raw_pointer_method(&mut self, node: &syn::ExprMethodCall) {
        if node.method != "as_ptr" && node.method != "as_mut_ptr" {
            return;
        }
        if expr_is_secret_like(&node.receiver) {
            self.emit(node.span());
        }
    }

    fn check_manual_zeroize_call(&mut self, node: &syn::ExprCall) {
        let Some(path) = call_path(&node.func) else {
            return;
        };
        let manual_funcs: &[&str] = &["write_bytes", "write_volatile", "copy_nonoverlapping"];
        let is_manual = path
            .segments
            .last()
            .map(|s| manual_funcs.iter().any(|m| s.ident == *m))
            .unwrap_or(false);
        if !is_manual {
            return;
        }
        if node.args.iter().any(expr_is_secret_like) {
            self.emit(node.span());
        }
    }
}

impl<'ast> Visit<'ast> for MemoryHygieneVisitor<'_, 'ast> {
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(self.check, Check::StaticSecret) {
            self.check_static_secret(node);
        }
        syn::visit::visit_item_static(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if matches!(self.check, Check::StaticSecret) {
            self.check_const_secret(node);
        }
        syn::visit::visit_item_const(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.check_call(node);
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.check_method_call(node);
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        if matches!(self.check, Check::UnsafeSecretBoundary)
            && block_contains_secret_like(&node.block)
        {
            self.emit(node.span());
        }
        syn::visit::visit_expr_unsafe(self, node);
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
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("token")
}

fn expr_is_secret_like(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Path(syn::ExprPath { path, .. }) => path_is_secret_like(path),
        syn::Expr::Reference(syn::ExprReference { expr, .. }) => expr_is_secret_like(expr),
        syn::Expr::MethodCall(syn::ExprMethodCall { receiver, .. }) => {
            expr_is_secret_like(receiver)
        }
        syn::Expr::Call(syn::ExprCall { func, .. }) => {
            if let syn::Expr::Path(syn::ExprPath { path, .. }) = func.as_ref() {
                path_is_secret_like(path)
            } else {
                false
            }
        }
        syn::Expr::Field(syn::ExprField { base, .. }) => expr_is_secret_like(base),
        _ => false,
    }
}

fn path_is_secret_like(path: &syn::Path) -> bool {
    path.segments
        .iter()
        .any(|s| is_secret_like(&s.ident.to_string()))
}

fn type_path_is_secret_like(ty: &syn::Type) -> bool {
    if let syn::Type::Path(syn::TypePath { path, .. }) = ty {
        path_is_secret_like(path)
    } else {
        false
    }
}

fn is_zero_literal(expr: &syn::Expr) -> bool {
    if let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Int(i),
        ..
    }) = expr
    {
        i.base10_parse::<u64>().ok() == Some(0)
    } else {
        false
    }
}

struct SecretFinder(bool);

impl<'ast> Visit<'ast> for SecretFinder {
    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        if expr_is_secret_like(node) {
            self.0 = true;
        }
        syn::visit::visit_expr(self, node);
    }
}

fn block_contains_secret_like(block: &syn::Block) -> bool {
    let mut finder = SecretFinder(false);
    finder.visit_block(block);
    finder.0
}

fn call_path(func: &syn::Expr) -> Option<&syn::Path> {
    match func {
        syn::Expr::Path(syn::ExprPath { path, .. }) => Some(path),
        _ => None,
    }
}

/// Rule modules expose their singletons as `pub static FOO: Foo = Foo;`.
/// Those should not be reported as static secrets.
fn is_rule_singleton_static(ty: &syn::Type, expr: &syn::Expr) -> bool {
    fn last_segment(ty: &syn::Type) -> Option<String> {
        if let syn::Type::Path(syn::TypePath { path, .. }) = ty {
            return path.segments.last().map(|s| s.ident.to_string());
        }
        None
    }

    fn expr_unit_struct(expr: &syn::Expr) -> Option<String> {
        match expr {
            syn::Expr::Path(syn::ExprPath { path, .. }) => {
                path.segments.last().map(|s| s.ident.to_string())
            }
            syn::Expr::Call(call) => match &*call.func {
                syn::Expr::Path(syn::ExprPath { path, .. }) => {
                    path.segments.last().map(|s| s.ident.to_string())
                }
                _ => None,
            },
            _ => None,
        }
    }

    let ty_name = last_segment(ty);
    let expr_name = expr_unit_struct(expr);
    ty_name.is_some() && ty_name == expr_name
}
