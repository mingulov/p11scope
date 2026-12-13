//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner tables: taint sources, sinks, AST probes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use syn::visit::Visit;
use syn::{Block, Expr, ExprMethodCall, Pat, Type};

use super::allow::Allowlist;
use super::{Site, Violation};

/// Map lookup methods that produce a mutable map-value pointer.
pub(crate) const TAINT_SOURCES: &[&str] = &["get_ptr_mut", "get_mut"];
/// Shared atomic counter path: local sinks (still edge-analyzed).
pub(crate) const LOCAL_SINKS: &[&str] = &["counter_add", "counter_max"];
/// Shared atomic path used directly: allowed intrinsics by final segment.
pub(crate) const ATOMIC_INTRINSICS: &[&str] = &["atomic_xadd", "atomic_cxchg"];
/// Read-only methods on a tainted receiver: no mutation, untainted result.
pub(crate) const READ_METHODS: &[&str] = &["read", "read_volatile", "is_null", "len"];
/// Pointer-preserving methods on a tainted receiver: result stays tainted.
pub(crate) const PTR_METHODS: &[&str] = &[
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
pub(crate) const PROPAGATE_METHODS: &[&str] = &[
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
pub(crate) const WRITE_METHODS: &[&str] =
    &["write", "write_volatile", "write_bytes", "write_unaligned"];
/// Value constructors: taint flows through, no hand-off.
pub(crate) const FLOW_CTORS: &[&str] = &["Some", "Ok", "Err", "drop"];
/// Benign macros: may mention tainted idents without mutating.
pub(crate) const BENIGN_MACROS: &[&str] = &[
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
pub(crate) const READ_PATHS: &[&str] =
    &["core::ptr::read", "core::ptr::read_volatile", "ptr::read"];
/// `core::ptr` write paths: a store through the first argument.
pub(crate) const WRITE_PATHS: &[&str] = &[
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
pub(crate) const FLOW_PATHS: &[&str] = &[
    "core::mem::transmute",
    "mem::transmute",
    "core::mem::drop",
    "mem::drop",
    "core::mem::forget",
    "mem::forget",
];

/// Pinned census of map-mutable-accessor call sites, by method. A new
/// lookup site changes the count and forces a review of the new flow.
pub(crate) const ACCESSOR_CENSUS: &[(&str, usize)] = &[("get_ptr_mut", 17), ("get_mut", 0)];

pub struct RustScan {
    pub sites: BTreeSet<Site>,
    pub violations: Vec<Violation>,
    pub accessor_counts: BTreeMap<String, usize>,
    pub static_muts: Vec<String>,
}

pub(crate) struct FnInfo<'a> {
    pub(crate) name: String,
    pub(crate) params: Vec<String>,
    pub(crate) body: &'a Block,
}

pub(crate) struct Ctx<'a> {
    pub(crate) file: &'a str,
    pub(crate) allow: &'a mut Allowlist,
    pub(crate) fns: HashMap<String, FnInfo<'a>>,
    pub(crate) closures: HashMap<String, (Vec<String>, &'a Expr)>,
    pub(crate) return_tainted: HashMap<String, bool>,
    pub(crate) analyzing: HashSet<String>,
    pub(crate) record: bool,
    pub(crate) sites: BTreeSet<Site>,
    pub(crate) violations: Vec<Violation>,
}

pub(crate) fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(crate) fn last_segment(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|segment| segment.ident.to_string())
        .unwrap_or_default()
}

pub(crate) fn strip_type_parens(mut ty: &Type) -> &Type {
    while let Type::Paren(paren) = ty {
        ty = &paren.elem;
    }
    ty
}

/// All identifier names bound by a pattern.
#[derive(Default)]
pub(crate) struct PatIdents {
    pub(crate) names: Vec<String>,
}

impl<'ast> Visit<'ast> for PatIdents {
    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        self.names.push(node.ident.to_string());
    }
}

pub(crate) fn pattern_idents(pat: &Pat) -> Vec<String> {
    let mut visitor = PatIdents::default();
    visitor.visit_pat(pat);
    visitor.names
}

/// Identifier names MENTIONED by a node, excluding member names
/// (`foo.value` mentions `foo`, not `value`) so field traffic cannot
/// taint or be tainted by coincidence.
#[derive(Default)]
pub(crate) struct Mentioned {
    pub(crate) names: HashSet<String>,
}

impl<'ast> Visit<'ast> for Mentioned {
    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        self.names.insert(node.to_string());
    }
    fn visit_member(&mut self, _node: &'ast syn::Member) {}
}

pub(crate) fn mentions_tainted(node: &Expr, tainted: &HashSet<String>) -> bool {
    let mut visitor = Mentioned::default();
    visitor.visit_expr(node);
    visitor.names.iter().any(|name| tainted.contains(name))
}

/// Same question for unparsed macro token streams (which syn's visitor
/// cannot enter): recurse over token trees collecting idents.
pub(crate) fn tokens_mention_tainted(
    tokens: &proc_macro2::TokenStream,
    tainted: &HashSet<String>,
) -> bool {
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
pub(crate) struct SourceProbe {
    pub(crate) found: bool,
}

impl<'ast> Visit<'ast> for SourceProbe {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if TAINT_SOURCES.contains(&node.method.to_string().as_str()) {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

pub(crate) fn contains_source(node: &Expr) -> bool {
    let mut probe = SourceProbe::default();
    probe.visit_expr(node);
    probe.found
}

pub(crate) fn strip_parens(mut expr: &Expr) -> &Expr {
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
pub(crate) fn lhs_shape(expr: &Expr, tainted: &HashSet<String>) -> Option<(String, String)> {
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
pub(crate) fn rhs_descriptor(expr: &Expr, _tainted: &HashSet<String>) -> String {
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

pub(crate) fn binop_word(op: &syn::BinOp) -> &'static str {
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
pub(crate) fn shape_base(expr: &Expr) -> String {
    let bare = strip_parens(expr);
    match bare {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => shape_base(&unary.expr),
        Expr::Path(path) if path.path.segments.len() == 1 => {
            path.path.segments[0].ident.to_string()
        }
        _ => "?".to_string(),
    }
}
