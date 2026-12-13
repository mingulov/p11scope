// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural Rust scanner: taint flows from `get_ptr_mut`/`get_mut` map
//! lookups through aliases, references, pointer arithmetic, closures and
//! local-helper edges; every store, compound assign, pointer write-method
//! or tainted hand-off to a non-sink callee is either consumed by the
//! allowlist or reported as a violation. AST-based throughout: parens,
//! line splits, temps and decoy tokens cannot change a classification.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Block, Expr, ExprBinary, ExprCall, ExprClosure, ExprMacro, ExprMethodCall, File, FnArg, Item,
    ItemFn, Local, Pat, Stmt, Type,
};

use super::allow::Allowlist;
use super::{
    RUST_BPF_FILES, Site, Violation, assert_no_violations, assert_sites_and_allowlist, read_source,
    repo_root,
};

/// Map lookup methods that produce a mutable map-value pointer.
const TAINT_SOURCES: &[&str] = &["get_ptr_mut", "get_mut"];
/// Shared atomic counter path: local sinks (still edge-analyzed).
const LOCAL_SINKS: &[&str] = &["counter_add", "counter_max"];
/// Shared atomic path used directly: allowed intrinsics by final segment.
const ATOMIC_INTRINSICS: &[&str] = &["atomic_xadd", "atomic_cxchg"];
/// Read-only methods on a tainted receiver: no mutation, untainted result.
const READ_METHODS: &[&str] = &["read", "read_volatile", "is_null", "len"];
/// Pointer-preserving methods on a tainted receiver: result stays tainted.
const PTR_METHODS: &[&str] = &[
    "add",
    "offset",
    "wrapping_add",
    "wrapping_offset",
    "wrapping_byte_add",
    "wrapping_byte_offset",
    "byte_add",
    "byte_offset",
    "cast",
    "as_mut_ptr",
    "as_mut",
    "as_ptr",
];
/// Option/Result combinators that propagate taint into the result.
const PROPAGATE_METHODS: &[&str] = &[
    "unwrap",
    "expect",
    "ok",
    "ok_or",
    "ok_or_else",
    "unwrap_or",
    "unwrap_or_else",
    "unwrap_unchecked",
    "and_then",
    "map",
    "map_or",
    "transpose",
];
/// Pointer write methods: a store through the receiver.
const WRITE_METHODS: &[&str] = &["write", "write_volatile", "write_bytes", "write_unaligned"];
/// Value constructors: taint flows through, no hand-off.
const FLOW_CTORS: &[&str] = &["Some", "Ok", "Err", "drop"];
/// Benign macros: may mention tainted idents without mutating.
const BENIGN_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "unreachable",
    "unimplemented",
    "todo",
    "format",
    "matches",
];
/// `core::ptr` read paths allowed on tainted pointers.
const READ_PATHS: &[&str] = &["core::ptr::read", "core::ptr::read_volatile", "ptr::read"];
/// `core::ptr` write paths: a store through the first argument.
const WRITE_PATHS: &[&str] = &[
    "core::ptr::write",
    "core::ptr::write_volatile",
    "core::ptr::write_bytes",
    "core::ptr::write_unaligned",
    "core::ptr::swap",
    "core::ptr::replace",
    "core::ptr::copy_to",
    "core::ptr::copy_from",
    "core::ptr::copy_nonoverlapping",
];
/// Reinterpretation paths: taint flows through, no hand-off.
const FLOW_PATHS: &[&str] = &[
    "core::mem::transmute",
    "mem::transmute",
    "core::mem::drop",
    "mem::drop",
    "core::mem::forget",
    "mem::forget",
];

/// Pinned census of map-mutable-accessor call sites, by method. A new
/// lookup site changes the count and forces a review of the new flow.
const ACCESSOR_CENSUS: &[(&str, usize)] = &[("get_ptr_mut", 17), ("get_mut", 0)];

pub struct RustScan {
    pub sites: BTreeSet<Site>,
    pub violations: Vec<Violation>,
    pub accessor_counts: BTreeMap<String, usize>,
    pub static_muts: Vec<String>,
}

struct FnInfo<'a> {
    name: String,
    params: Vec<String>,
    body: &'a Block,
}

struct Ctx<'a> {
    file: &'a str,
    allow: &'a mut Allowlist,
    fns: HashMap<String, FnInfo<'a>>,
    closures: HashMap<String, (Vec<String>, &'a Expr)>,
    return_tainted: HashMap<String, bool>,
    analyzing: HashSet<String>,
    record: bool,
    sites: BTreeSet<Site>,
    violations: Vec<Violation>,
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn last_segment(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|segment| segment.ident.to_string())
        .unwrap_or_default()
}

fn strip_type_parens(mut ty: &Type) -> &Type {
    while let Type::Paren(paren) = ty {
        ty = &paren.elem;
    }
    ty
}

/// All identifier names bound by a pattern.
#[derive(Default)]
struct PatIdents {
    names: Vec<String>,
}

impl<'ast> Visit<'ast> for PatIdents {
    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        self.names.push(node.ident.to_string());
    }
}

fn pattern_idents(pat: &Pat) -> Vec<String> {
    let mut visitor = PatIdents::default();
    visitor.visit_pat(pat);
    visitor.names
}

/// Identifier names MENTIONED by a node, excluding member names
/// (`foo.value` mentions `foo`, not `value`) so field traffic cannot
/// taint or be tainted by coincidence.
#[derive(Default)]
struct Mentioned {
    names: HashSet<String>,
}

impl<'ast> Visit<'ast> for Mentioned {
    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        self.names.insert(node.to_string());
    }
    fn visit_member(&mut self, _node: &'ast syn::Member) {}
}

fn mentions_tainted(node: &Expr, tainted: &HashSet<String>) -> bool {
    let mut visitor = Mentioned::default();
    visitor.visit_expr(node);
    visitor.names.iter().any(|name| tainted.contains(name))
}

/// Same question for unparsed macro token streams (which syn's visitor
/// cannot enter): recurse over token trees collecting idents.
fn tokens_mention_tainted(tokens: &proc_macro2::TokenStream, tainted: &HashSet<String>) -> bool {
    use proc_macro2::TokenTree;
    for tree in tokens.clone() {
        match tree {
            TokenTree::Ident(ident) => {
                if tainted.contains(&ident.to_string()) {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                if tokens_mention_tainted(&group.stream(), tainted) {
                    return true;
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

/// True when the node contains a map-mutable-accessor call.
#[derive(Default)]
struct SourceProbe {
    found: bool,
}

impl<'ast> Visit<'ast> for SourceProbe {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if TAINT_SOURCES.contains(&node.method.to_string().as_str()) {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

fn contains_source(node: &Expr) -> bool {
    let mut probe = SourceProbe::default();
    probe.visit_expr(node);
    probe.found
}

fn strip_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(paren) => expr = &paren.expr,
            Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

/// Describe an assignment left-hand side over tainted base, if any.
/// Returns (shape, member).
fn lhs_shape(expr: &Expr, tainted: &HashSet<String>) -> Option<(String, String)> {
    let bare = strip_parens(expr);
    match bare {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            if mentions_tainted(&unary.expr, tainted) {
                return Some(("deref_store".to_string(), String::new()));
            }
            None
        }
        Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            let base = strip_parens(&field.base);
            if let Expr::Unary(unary) = base
                && matches!(unary.op, syn::UnOp::Deref(_))
                && mentions_tainted(&unary.expr, tainted)
            {
                return Some(("deref_member_store".to_string(), member));
            }
            if mentions_tainted(&field.base, tainted) {
                return Some(("member_store".to_string(), member));
            }
            None
        }
        Expr::Index(index) => {
            if mentions_tainted(&index.expr, tainted) {
                return Some(("index_store".to_string(), String::new()));
            }
            None
        }
        Expr::Reference(_) | Expr::Path(_) | Expr::Macro(_) => None,
        _ => {
            if mentions_tainted(bare, tainted) {
                return Some(("complex_store".to_string(), String::new()));
            }
            None
        }
    }
}

/// Right-hand-side descriptor for allowlist matching. Deliberately
/// CONTEXT-FREE (source shape only, never taint): the same store is
/// analyzed under direct and edge contexts, and a taint-sensitive
/// descriptor would split one line into disagreeing entries.
fn rhs_descriptor(expr: &Expr, _tainted: &HashSet<String>) -> String {
    let bare = strip_parens(expr);
    match bare {
        Expr::Path(path) if path.path.segments.len() == 1 => {
            format!("ident:{}", path.path.segments[0].ident)
        }
        Expr::Path(path) => format!("path:{}", path_text(&path.path)),
        Expr::Lit(lit) => {
            if let syn::Lit::Int(int) = &lit.lit {
                format!("lit:{}", int.base10_digits())
            } else {
                "lit:other".to_string()
            }
        }
        Expr::Call(call) => match strip_parens(&call.func) {
            Expr::Path(path) => format!("call:{}", path_text(&path.path)),
            _ => "call:indirect".to_string(),
        },
        Expr::MethodCall(call) => format!("method:{}", call.method),
        Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            format!("member:{}.{}", shape_base(&field.base), member)
        }
        Expr::Index(index) => format!("index:{}", shape_base(&index.expr)),
        Expr::Reference(_) => "ref".to_string(),
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => "deref".to_string(),
        Expr::Unary(_) => "unary".to_string(),
        Expr::Binary(binary) => format!("binop:{}", binop_word(&binary.op)),
        Expr::Cast(cast) => format!("cast:{}", rhs_descriptor(&cast.expr, _tainted)),
        Expr::Try(_) => "try".to_string(),
        Expr::Struct(_) => "struct".to_string(),
        Expr::Macro(mac) => format!("macro:{}", last_segment(&mac.mac.path)),
        _ => "complex".to_string(),
    }
}

fn binop_word(op: &syn::BinOp) -> &'static str {
    match op {
        syn::BinOp::Add(_) => "+",
        syn::BinOp::Sub(_) => "-",
        syn::BinOp::Mul(_) => "*",
        syn::BinOp::Div(_) => "/",
        syn::BinOp::Rem(_) => "%",
        syn::BinOp::And(_) => "&&",
        syn::BinOp::Or(_) => "||",
        syn::BinOp::BitXor(_) => "^",
        syn::BinOp::BitAnd(_) => "&",
        syn::BinOp::BitOr(_) => "|",
        syn::BinOp::Shl(_) => "<<",
        syn::BinOp::Shr(_) => ">>",
        syn::BinOp::Eq(_) => "==",
        syn::BinOp::Lt(_) => "<",
        syn::BinOp::Le(_) => "<=",
        syn::BinOp::Ne(_) => "!=",
        syn::BinOp::Ge(_) => ">=",
        syn::BinOp::Gt(_) => ">",
        _ => "assign",
    }
}

/// Base ident rendering for member shapes: `stats.max_ns`.
fn shape_base(expr: &Expr) -> String {
    let bare = strip_parens(expr);
    match bare {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => shape_base(&unary.expr),
        Expr::Path(path) if path.path.segments.len() == 1 => {
            path.path.segments[0].ident.to_string()
        }
        _ => "?".to_string(),
    }
}

impl<'a> Ctx<'a> {
    fn line_of<T: Spanned>(&self, node: &T) -> usize {
        node.span().start().line
    }

    fn violate(&mut self, function: &str, line: usize, shape: &str, detail: String) {
        if !self.record {
            return;
        }
        self.violations.push(Violation {
            file: self.file.to_string(),
            line,
            function: function.to_string(),
            shape: shape.to_string(),
            detail,
        });
    }

    fn site(&mut self, function: &str, via: String) {
        if !self.record {
            return;
        }
        self.sites.insert(Site {
            file: self.file.to_string(),
            function: function.to_string(),
            via,
        });
    }

    fn tail_tainted(block: &Block, tainted: &HashSet<String>, ctx: &Self) -> bool {
        match block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => ctx.expr_tainted(tail, tainted),
            _ => false,
        }
    }

    /// Taint carried by a value expression.
    fn expr_tainted(&self, expr: &Expr, tainted: &HashSet<String>) -> bool {
        let bare = strip_parens(expr);
        if contains_source(bare) {
            return true;
        }
        match bare {
            Expr::Path(path) if path.path.segments.len() == 1 => {
                tainted.contains(&path.path.segments[0].ident.to_string())
            }
            Expr::Reference(reference) => {
                reference.mutability.is_some() && mentions_tainted(&reference.expr, tainted)
            }
            Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => false,
            Expr::Cast(cast) => {
                // Fail closed (M8b): a cast never launders taint. The
                // old Ptr-target gate let `value as usize` wash the
                // binding clean, so a later `as *mut` recast
                // dereferenced untainted. Any re-binding of taint
                // stays tainted; only never-dereferenced integers
                // stay harmless (taint alone is not a violation).
                mentions_tainted(&cast.expr, tainted)
            }
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                let recv =
                    mentions_tainted(&call.receiver, tainted) || contains_source(&call.receiver);
                (PTR_METHODS.contains(&method.as_str())
                    || PROPAGATE_METHODS.contains(&method.as_str()))
                    && recv
            }
            Expr::Call(call) => {
                if let Expr::Path(path) = strip_parens(&call.func) {
                    if path.path.segments.len() == 1 {
                        let name = path.path.segments[0].ident.to_string();
                        if self.return_tainted.get(&name).copied().unwrap_or(false) {
                            return true;
                        }
                    } else {
                        // Intrinsics and value-returning paths yield
                        // scalars, never map pointers, no matter how
                        // tainted their inputs are.
                        let full = path_text(&path.path);
                        let last = last_segment(&path.path);
                        if ATOMIC_INTRINSICS.contains(&last.as_str())
                            || READ_PATHS.contains(&full.as_str())
                            || WRITE_PATHS.contains(&full.as_str())
                        {
                            return false;
                        }
                    }
                }
                // Closure arguments are code, not values: a callee that
                // returns a closure's captured map pointer would need a
                // visible local wrapper. Closure BODIES are still walked
                // for stores through their own path.
                call.args
                    .iter()
                    .filter(|arg| !matches!(strip_parens(arg), Expr::Closure(_)))
                    .any(|arg| mentions_tainted(arg, tainted))
            }
            Expr::Try(inner) => self.expr_tainted(&inner.expr, tainted),
            // Value of a block is its tail expression (`unsafe {
            // atomic_cxchg(..) }` yields scalars, not pointers).
            Expr::Block(block) => Self::tail_tainted(&block.block, tainted, self),
            Expr::Unsafe(block) => Self::tail_tainted(&block.block, tainted, self),
            Expr::Const(block) => Self::tail_tainted(&block.block, tainted, self),
            _ => mentions_tainted(bare, tainted),
        }
    }

    fn bind_pattern(&self, pat: &Pat, init: &Expr, tainted: &mut HashSet<String>) {
        for name in pattern_idents(pat) {
            tainted.remove(&name);
        }
        if self.expr_tainted(init, tainted) {
            for name in pattern_idents(pat) {
                tainted.insert(name);
            }
        }
    }

    fn analyze_edge(
        &mut self,
        callee: &str,
        caller: &str,
        line: usize,
        args: &[&Expr],
        tainted: &HashSet<String>,
    ) {
        if self.fns.contains_key(callee) {
            if self.analyzing.contains(callee) {
                return;
            }
            self.analyzing.insert(callee.to_string());
            let (params, body, name) = {
                let info = self.fns.get(callee).unwrap();
                (info.params.clone(), info.body, info.name.clone())
            };
            let mut inner = HashSet::new();
            for (param, arg) in params.iter().zip(args.iter()) {
                if self.expr_tainted(arg, tainted) || contains_source(arg) {
                    inner.insert(param.clone());
                }
            }
            self.walk_block(body, &name, &mut inner);
            self.analyzing.remove(callee);
        } else if self.closures.contains_key(callee) {
            let (params, body) = {
                let (params, body) = self.closures.get(callee).unwrap();
                (params.clone(), *body)
            };
            let mut inner = tainted.clone();
            for (param, arg) in params.iter().zip(args.iter()) {
                if self.expr_tainted(arg, tainted) || contains_source(arg) {
                    inner.insert(param.clone());
                }
            }
            self.walk_expr(body, caller, &mut inner);
        } else if callee.contains("::") {
            self.violate(
                caller,
                line,
                "call_path",
                format!("tainted hand-off to {callee}"),
            );
        } else {
            self.violate(
                caller,
                line,
                "call_unknown",
                format!("tainted hand-off to {callee}"),
            );
        }
    }

    fn walk_call(&mut self, call: &ExprCall, function: &str, tainted: &mut HashSet<String>) {
        for arg in &call.args {
            self.walk_closures_in(arg, function, tainted);
        }
        let direct: Vec<&Expr> = call
            .args
            .iter()
            .filter(|arg| {
                let bare = strip_parens(arg);
                !matches!(bare, Expr::Closure(_)) && self.expr_tainted(bare, tainted)
            })
            .collect();
        if direct.is_empty() {
            for arg in &call.args {
                self.walk_expr(arg, function, tainted);
            }
            return;
        }
        let func = strip_parens(&call.func);
        let Expr::Path(path) = func else {
            self.violate(
                function,
                self.line_of(call),
                "call_indirect",
                "tainted callee".to_string(),
            );
            return;
        };

        let full = path_text(&path.path);
        if path.path.segments.len() == 1 {
            if FLOW_CTORS.contains(&full.as_str()) {
                return;
            }
            if LOCAL_SINKS.contains(&full.as_str()) {
                self.site(function, format!("sink:{full}"));
                // The sink's own body is analyzed when its defining file
                // is scanned; a cross-file call has no local edge and
                // must not be an unknown hand-off.
                if !self.fns.contains_key(&full) && !self.closures.contains_key(&full) {
                    return;
                }
            }
            let arg_refs: Vec<&Expr> = call.args.iter().collect();
            self.analyze_edge(&full, function, self.line_of(call), &arg_refs, tainted);
            return;
        }
        let last = last_segment(&path.path);
        if ATOMIC_INTRINSICS.contains(&last.as_str()) {
            self.site(function, format!("sink:{full}"));
            return;
        }
        if READ_PATHS.contains(&full.as_str()) || FLOW_PATHS.contains(&full.as_str()) {
            return;
        }
        if WRITE_PATHS.contains(&full.as_str()) {
            let rhs = call
                .args
                .iter()
                .nth(1)
                .map(|arg| rhs_descriptor(arg, tainted))
                .unwrap_or_else(|| "none".to_string());
            let shape = format!("ptr_write:{last}");
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(call),
                    &shape,
                    format!("unallowlisted write path ({rhs})"),
                ),
            }
            return;
        }
        self.violate(
            function,
            self.line_of(call),
            "call_path",
            format!("tainted hand-off to {full}"),
        );
    }

    fn walk_method_call(
        &mut self,
        call: &ExprMethodCall,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        let method = call.method.to_string();
        for arg in &call.args {
            self.walk_closures_in(arg, function, tainted);
        }
        self.walk_closures_in(&call.receiver, function, tainted);
        let recv_tainted =
            mentions_tainted(&call.receiver, tainted) || contains_source(&call.receiver);
        let args_tainted = call
            .args
            .iter()
            .any(|arg| self.expr_tainted(strip_parens(arg), tainted));
        if !recv_tainted {
            if args_tainted {
                self.violate(
                    function,
                    self.line_of(call),
                    "method_arg",
                    format!("tainted argument to .{method}()"),
                );
            }
            self.walk_expr(&call.receiver, function, tainted);
            for arg in &call.args {
                self.walk_expr(arg, function, tainted);
            }
            return;
        }
        if READ_METHODS.contains(&method.as_str()) {
            return;
        }
        if PTR_METHODS.contains(&method.as_str()) || PROPAGATE_METHODS.contains(&method.as_str()) {
            for arg in &call.args {
                if let Expr::Closure(closure) = strip_parens(arg) {
                    let mut inner = tainted.clone();
                    for input in &closure.inputs {
                        for name in pattern_idents(input) {
                            inner.insert(name);
                        }
                    }
                    self.walk_expr(&closure.body, function, &mut inner);
                } else {
                    self.walk_expr(arg, function, tainted);
                }
            }
            return;
        }
        if WRITE_METHODS.contains(&method.as_str()) {
            let rhs = call
                .args
                .first()
                .map(|arg| rhs_descriptor(arg, tainted))
                .unwrap_or_else(|| "none".to_string());
            let shape = format!("method_write:{method}");
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(call),
                    &shape,
                    format!("unallowlisted pointer write ({rhs})"),
                ),
            }
            return;
        }
        self.violate(
            function,
            self.line_of(call),
            "method_call",
            format!("tainted receiver method .{method}()"),
        );
    }

    fn walk_closures_in(&mut self, expr: &Expr, function: &str, tainted: &mut HashSet<String>) {
        struct Finder<'x> {
            found: Vec<&'x ExprClosure>,
        }
        impl<'x, 'ast> Visit<'ast> for Finder<'x>
        where
            'ast: 'x,
        {
            fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
                self.found.push(node);
            }
        }
        let mut finder = Finder { found: Vec::new() };
        finder.visit_expr(expr);
        for closure in finder.found {
            self.walk_expr(&closure.body, function, &mut tainted.clone());
        }
    }

    fn walk_macro(&mut self, mac: &ExprMacro, function: &str, tainted: &mut HashSet<String>) {
        let name = last_segment(&mac.mac.path);
        if !tokens_mention_tainted(&mac.mac.tokens, tainted) {
            return;
        }
        if name == "addr_of_mut" || name == "addr_of" {
            match syn::parse2::<Expr>(mac.mac.tokens.clone()) {
                Ok(inner) => self.walk_expr(&inner, function, tainted),
                Err(err) => self.violate(
                    function,
                    self.line_of(mac),
                    "macro_unparsed",
                    format!("{name}: {err}"),
                ),
            }
            return;
        }
        if BENIGN_MACROS.contains(&name.as_str()) {
            return;
        }
        self.violate(
            function,
            self.line_of(mac),
            "macro_tainted",
            format!("tainted ident inside {name}!"),
        );
    }

    fn walk_assign(
        &mut self,
        left: &Expr,
        right: Option<&Expr>,
        compound: bool,
        expr: &Expr,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        if let Some((shape, member)) = lhs_shape(left, tainted) {
            let base = match strip_parens(left) {
                Expr::Field(field) => shape_base(&field.base),
                Expr::Unary(unary) => shape_base(&unary.expr),
                Expr::Index(index) => shape_base(&index.expr),
                _ => "?".to_string(),
            };
            let mut shape = if member.is_empty() {
                shape
            } else {
                format!("{shape}:{base}.{member}")
            };
            if compound {
                shape = shape.replacen("_store", "_compound", 1);
            }
            let rhs = right
                .map(|rhs| rhs_descriptor(rhs, tainted))
                .unwrap_or_else(|| "none".to_string());
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(expr),
                    &shape,
                    format!("unallowlisted map-value store ({rhs})"),
                ),
            }
            if let Some(rhs) = right {
                self.walk_expr(rhs, function, tainted);
            }
            return;
        }
        if let Expr::Path(path) = strip_parens(left)
            && path.path.segments.len() == 1
        {
            let name = path.path.segments[0].ident.to_string();
            let keep = right
                .map(|rhs| self.expr_tainted(rhs, tainted))
                .unwrap_or(false);
            if keep {
                tainted.insert(name);
            } else {
                tainted.remove(&name);
            }
        }
        if let Some(rhs) = right {
            self.walk_expr(rhs, function, tainted);
        }
    }

    fn walk_expr(&mut self, expr: &Expr, function: &str, tainted: &mut HashSet<String>) {
        match strip_parens(expr) {
            Expr::Assign(assign) => self.walk_assign(
                &assign.left,
                Some(&assign.right),
                false,
                expr,
                function,
                tainted,
            ),
            Expr::Binary(binary) => {
                if is_compound_assign(binary) {
                    self.walk_assign(
                        &binary.left,
                        Some(&binary.right),
                        true,
                        expr,
                        function,
                        tainted,
                    );
                } else {
                    self.walk_expr(&binary.left, function, tainted);
                    self.walk_expr(&binary.right, function, tainted);
                }
            }
            Expr::Call(call) => self.walk_call(call, function, tainted),
            Expr::MethodCall(call) => self.walk_method_call(call, function, tainted),
            Expr::Macro(mac) => self.walk_macro(mac, function, tainted),
            Expr::Block(block) => self.walk_block(&block.block, function, tainted),
            Expr::Unsafe(unsafe_block) => self.walk_block(&unsafe_block.block, function, tainted),
            Expr::Const(const_block) => self.walk_block(&const_block.block, function, tainted),
            Expr::If(expr_if) => {
                self.walk_expr(&expr_if.cond, function, tainted);
                self.walk_block(&expr_if.then_branch, function, tainted);
                if let Some((_, otherwise)) = &expr_if.else_branch {
                    self.walk_expr(otherwise, function, tainted);
                }
            }
            Expr::Match(expr_match) => {
                let scrutinee_tainted = self.expr_tainted(&expr_match.expr, tainted)
                    || contains_source(&expr_match.expr);
                self.walk_expr(&expr_match.expr, function, tainted);
                for arm in &expr_match.arms {
                    let mut inner = tainted.clone();
                    if scrutinee_tainted {
                        for name in pattern_idents(&arm.pat) {
                            inner.insert(name);
                        }
                    }
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard, function, &mut inner);
                    }
                    self.walk_expr(&arm.body, function, &mut inner);
                }
            }
            Expr::While(expr_while) => {
                self.walk_expr(&expr_while.cond, function, tainted);
                self.walk_block(&expr_while.body, function, tainted);
            }
            Expr::Loop(expr_loop) => self.walk_block(&expr_loop.body, function, tainted),
            Expr::ForLoop(expr_for) => {
                let mut inner = tainted.clone();
                self.bind_pattern(&expr_for.pat, &expr_for.expr, &mut inner);
                self.walk_expr(&expr_for.expr, function, tainted);
                self.walk_block(&expr_for.body, function, &mut inner);
            }
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    if mentions_tainted(value, tainted) || self.expr_tainted(value, tainted) {
                        self.return_tainted.insert(function.to_string(), true);
                    }
                    self.walk_expr(value, function, tainted);
                }
            }
            Expr::Break(brk) => {
                if let Some(value) = &brk.expr {
                    self.walk_expr(value, function, tainted);
                }
            }
            Expr::Closure(closure) => {
                self.walk_expr(&closure.body, function, &mut tainted.clone());
            }
            Expr::Reference(reference) => self.walk_expr(&reference.expr, function, tainted),
            Expr::Unary(unary) => self.walk_expr(&unary.expr, function, tainted),
            Expr::Cast(cast) => self.walk_expr(&cast.expr, function, tainted),
            Expr::Try(inner) => self.walk_expr(&inner.expr, function, tainted),
            Expr::Await(inner) => self.walk_expr(&inner.base, function, tainted),
            Expr::Field(field) => self.walk_expr(&field.base, function, tainted),
            Expr::Index(index) => {
                self.walk_expr(&index.expr, function, tainted);
                self.walk_expr(&index.index, function, tainted);
            }
            Expr::Array(array) => {
                for element in &array.elems {
                    self.walk_expr(element, function, tainted);
                }
            }
            Expr::Repeat(repeat) => {
                self.walk_expr(&repeat.expr, function, tainted);
                self.walk_expr(&repeat.len, function, tainted);
            }
            Expr::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.walk_expr(element, function, tainted);
                }
            }
            Expr::Struct(expr_struct) => {
                for field in &expr_struct.fields {
                    self.walk_expr(&field.expr, function, tainted);
                }
                if let Some(rest) = &expr_struct.rest {
                    self.walk_expr(rest, function, tainted);
                }
            }
            Expr::Let(expr_let) => {
                let mut inner = tainted.clone();
                self.bind_pattern(&expr_let.pat, &expr_let.expr, &mut inner);
                // let-chains stabilize the binding in the enclosing scope.
                *tainted = inner;
                self.walk_expr(&expr_let.expr, function, tainted);
            }
            Expr::Range(range) => {
                if let Some(start) = &range.start {
                    self.walk_expr(start, function, tainted);
                }
                if let Some(end) = &range.end {
                    self.walk_expr(end, function, tainted);
                }
            }
            Expr::RawAddr(raw) => self.walk_expr(&raw.expr, function, tainted),
            _ => {}
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt, function: &str, tainted: &mut HashSet<String>) {
        match stmt {
            Stmt::Local(local) => self.walk_local(local, function, tainted),
            Stmt::Expr(expr, _) => self.walk_expr(expr, function, tainted),
            Stmt::Item(item) => self.walk_item(item, function),
            Stmt::Macro(mac) => {
                let name = last_segment(&mac.mac.path);
                if tokens_mention_tainted(&mac.mac.tokens, tainted)
                    && !BENIGN_MACROS.contains(&name.as_str())
                    && name != "addr_of_mut"
                    && name != "addr_of"
                {
                    self.violate(
                        function,
                        self.line_of(mac),
                        "macro_tainted",
                        format!("tainted ident inside {name}!"),
                    );
                }
            }
        }
    }

    fn walk_local(&mut self, local: &Local, function: &str, tainted: &mut HashSet<String>) {
        if let Pat::Ident(binding) = &local.pat
            && binding.ident == "_"
        {
            if let Some(init) = &local.init {
                self.walk_expr(&init.expr, function, tainted);
            }
            return;
        }
        let Some(init) = &local.init else {
            for name in pattern_idents(&local.pat) {
                tainted.remove(&name);
            }
            return;
        };
        if matches!(strip_parens(&init.expr), Expr::Closure(_)) {
            // Recorded in the closure pre-pass; analyze the body inline too.
            self.walk_expr(&init.expr, function, tainted);
            return;
        }
        self.bind_pattern(&local.pat, &init.expr, tainted);
        self.walk_expr(&init.expr, function, tainted);
    }

    fn walk_block(&mut self, block: &Block, function: &str, tainted: &mut HashSet<String>) {
        for stmt in &block.stmts {
            self.walk_stmt(stmt, function, tainted);
        }
    }

    fn walk_item(&mut self, item: &Item, parent: &str) {
        if let Item::Fn(func) = item {
            let name = format!("{parent}::{}", func.sig.ident);
            let mut tainted = HashSet::new();
            self.walk_block(&func.block, &name, &mut tainted);
        }
    }

    fn analyze_all(&mut self) {
        // Entry environments start EMPTY: taint flows from map lookups
        // and through caller edges only. Seeding `*mut` params as
        // tainted would misclassify every ringbuf-owned or stack-owned
        // pointer parameter (object tails, discovery entries) as a map
        // value. Same-file stores through params are still caught: each
        // tainted call site re-analyzes the callee body with tainted
        // params. Cross-file tainted calls have no local edge and fail
        // as unknown hand-offs instead of going silently blind.
        let snapshot: Vec<(String, &Block)> = self
            .fns
            .values()
            .map(|info| (info.name.clone(), info.body))
            .collect();
        for (name, body) in &snapshot {
            let mut tainted = HashSet::new();
            self.walk_block(body, name, &mut tainted);
        }
    }

    fn collect_closures(&mut self, body: &'a Block) {
        struct Finder<'x> {
            found: Vec<(String, Vec<String>, &'x Expr)>,
        }
        impl<'x, 'ast> Visit<'ast> for Finder<'x>
        where
            'ast: 'x,
        {
            fn visit_local(&mut self, node: &'ast Local) {
                if let Pat::Ident(binding) = &node.pat
                    && let Some(init) = &node.init
                    && let Expr::Closure(closure) = strip_parens(&init.expr)
                {
                    let params: Vec<String> =
                        closure.inputs.iter().flat_map(pattern_idents).collect();
                    self.found
                        .push((binding.ident.to_string(), params, &closure.body));
                }
                syn::visit::visit_local(self, node);
            }
        }
        let mut finder = Finder { found: Vec::new() };
        finder.visit_block(body);
        for (name, params, body) in finder.found {
            self.closures.insert(name, (params, body));
        }
    }
}

fn is_compound_assign(binary: &ExprBinary) -> bool {
    // syn 2 operator variants carry their token spans.
    matches!(
        binary.op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

fn fn_params(sig: &syn::Signature) -> Vec<String> {
    let mut names = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => {
                names.push("self".to_string());
            }
            FnArg::Typed(typed) => {
                for bound in pattern_idents(&typed.pat) {
                    names.push(bound);
                }
            }
        }
    }
    names
}

fn method_name(item: &ItemFn) -> String {
    item.sig.ident.to_string()
}

/// Collect functions from items, recursing into inline modules with
/// `mod::fn` names. File modules (`mod foo;`) carry no inline content:
/// their files are scanned separately.
fn collect_rust_fns<'a>(items: &'a [Item], prefix: String, ctx: &mut Ctx<'a>) {
    for item in items {
        match item {
            Item::Fn(func) => {
                let params = fn_params(&func.sig);
                let name = format!("{prefix}{}", method_name(func));
                ctx.fns.insert(
                    name.clone(),
                    FnInfo {
                        name,
                        params,
                        body: &func.block,
                    },
                );
            }
            Item::Impl(block) => {
                let ty = match strip_type_parens(&block.self_ty) {
                    Type::Path(path) => path_text(&path.path),
                    _ => "?".to_string(),
                };
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner {
                        let params = fn_params(&method.sig);
                        let name = format!("{prefix}{ty}::{}", method.sig.ident);
                        ctx.fns.insert(
                            name.clone(),
                            FnInfo {
                                name,
                                params,
                                body: &method.block,
                            },
                        );
                    }
                }
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    let nested = format!("{prefix}{}::", module.ident);
                    collect_rust_fns(content, nested, &mut *ctx);
                }
            }
            Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(method) = inner
                        && let Some(default) = &method.default
                    {
                        let params = fn_params(&method.sig);
                        let name = format!("{prefix}{}::{}", tr.ident, method.sig.ident);
                        ctx.fns.insert(
                            name.clone(),
                            FnInfo {
                                name,
                                params,
                                body: default,
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Item kinds that can never carry executable bodies. Anything else
/// fails loudly instead of hiding a function.
fn assert_no_hidden_rust_items(items: &[Item], file: &str) {
    for item in items {
        match item {
            Item::Fn(_) | Item::Impl(_) | Item::Mod(_) => {}
            Item::Const(_)
            | Item::Static(_)
            | Item::Type(_)
            | Item::Struct(_)
            | Item::Enum(_)
            | Item::Union(_)
            | Item::Trait(_)
            | Item::TraitAlias(_)
            | Item::Use(_)
            | Item::ExternCrate(_)
            | Item::ForeignMod(_)
            | Item::Macro(_)
            | Item::Verbatim(_) => {}
            _ => panic!("{file}: unhandled item kind hides possible bodies"),
        }
    }
}

/// Single-pass census of accessor calls plus `static mut` items.
struct Census {
    counts: BTreeMap<String, usize>,
    static_muts: Vec<String>,
}

impl<'ast> Visit<'ast> for Census {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        if TAINT_SOURCES.contains(&method.as_str()) {
            *self.counts.entry(method).or_insert(0) += 1;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(node.mutability, syn::StaticMutability::Mut(_)) {
            self.static_muts.push(node.ident.to_string());
        }
        syn::visit::visit_item_static(self, node);
    }
}

/// Scan one Rust source text. `file` is the short name used in records.
pub fn scan_rust_source(file: &str, text: &str, allow: &mut Allowlist) -> RustScan {
    let parsed: File = match syn::parse_file(text) {
        Ok(file) => file,
        Err(err) => {
            return RustScan {
                sites: BTreeSet::new(),
                violations: vec![Violation {
                    file: file.to_string(),
                    line: err.span().start().line,
                    function: String::new(),
                    shape: "parse_error".to_string(),
                    detail: err.to_string(),
                }],
                accessor_counts: BTreeMap::new(),
                static_muts: Vec::new(),
            };
        }
    };
    let mut ctx = Ctx {
        file,
        allow,
        fns: HashMap::new(),
        closures: HashMap::new(),
        return_tainted: HashMap::new(),
        analyzing: HashSet::new(),
        record: false,
        sites: BTreeSet::new(),
        violations: Vec::new(),
    };
    collect_rust_fns(&parsed.items, String::new(), &mut ctx);
    // Fail closed on unhandled item kinds that could hide bodies.
    assert_no_hidden_rust_items(&parsed.items, file);
    let bodies: Vec<&Block> = ctx.fns.values().map(|info| info.body).collect();
    for body in bodies {
        ctx.collect_closures(body);
    }
    // Return-taint fixpoint (dry runs), then one recording pass.
    for _ in 0..5 {
        let before = ctx.return_tainted.clone();
        ctx.analyze_all();
        if ctx.return_tainted == before {
            break;
        }
    }
    ctx.record = true;
    ctx.analyze_all();
    let mut census = Census {
        counts: BTreeMap::new(),
        static_muts: Vec::new(),
    };
    census.visit_file(&parsed);
    let mut violations = ctx.violations;
    violations.sort_by_key(|a| a.display());
    violations.dedup_by(|a, b| a.display() == b.display());
    RustScan {
        sites: ctx.sites,
        violations,
        accessor_counts: census.counts,
        static_muts: census.static_muts,
    }
}

#[test]
fn rust_map_values_have_no_unclassified_mutation() {
    let root = repo_root();
    let mut allow = Allowlist::load_lang("rust");
    let mut sites = BTreeSet::new();
    let mut violations = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut static_muts = Vec::new();
    for rel in RUST_BPF_FILES {
        let text = read_source(&root, rel);
        let short = rel.rsplit('/').next().unwrap_or(rel);
        let scan = scan_rust_source(short, &text, &mut allow);
        sites.extend(scan.sites);
        violations.extend(scan.violations);
        for (method, count) in scan.accessor_counts {
            *counts.entry(method).or_insert(0) += count;
        }
        static_muts.extend(
            scan.static_muts
                .into_iter()
                .map(|name| format!("{short}::{name}")),
        );
    }
    for (method, expected) in ACCESSOR_CENSUS {
        let actual = counts.get(*method).copied().unwrap_or(0);
        assert_eq!(
            actual, *expected,
            "accessor census drift for .{method}(): review the new lookup flow"
        );
    }
    assert!(
        static_muts.is_empty(),
        "unexpected `static mut` items (unowned mutation):\n  {}",
        static_muts.join("\n  ")
    );
    assert_no_violations(&violations, "rust");
    let rust_sites: BTreeSet<Site> = sites.into_iter().collect();
    assert_sites_and_allowlist(rust_sites, &allow, "rust");
}
