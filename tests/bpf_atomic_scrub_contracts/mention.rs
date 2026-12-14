//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counted-map op rules shared by the counted-construction census:
//! the counted map idents, the map-method and chain allowlists, the
//! raw-helper allowlist and the shape predicates that keep an op on a
//! counted root honest (copy-out closures, UFCS spellings, use-tree
//! aliases). These are structural rules over the pinned aya surface,
//! not a taint analysis: the census pins occurrences and the helper
//! bodies are pinned exactly.
//!
//! Allowlist discipline: every entry names a production use and its
//! reason. An unobserved-but-safe spelling stays refused until a
//! review adds it with a RED control: fail closed, never fail open.

use std::collections::HashSet;

use syn::visit::Visit;
use syn::{Expr, Pat, Stmt};

/// The counted maps: the only map idents the construction covers.
/// Exact segment equality (`INFO` never matches `INFO_LIVE` or an
/// `INFO_EVIDENCE_*` cell).
pub(crate) const COUNTED_MAPS: [&str; 4] = ["INFO_START", "INFO_LIVE", "INFO", "DISCOVERY"];

/// Mutating map methods (aya-ebpf 0.2.1): every spelling refuses
/// outside the counted helpers and the reasoned op allowlist.
/// `insert`/`remove`/`reserve` are the production forms;
/// `reserve_bytes`/`output` are the same ring loss channels under
/// another name (`RingBuf::reserve_bytes` lowers to
/// `bpf_ringbuf_reserve`; `RingBuf::output` lowers to
/// `bpf_ringbuf_output` and drops the record on a full ring).
pub(crate) const MUTATING_METHODS: [&str; 5] =
    ["insert", "remove", "reserve", "reserve_bytes", "output"];

/// Non-mutating map methods allowed on a counted receiver, with
/// their production use and reason. `get_ptr` reads are tracked by
/// the taint checker, never stored through. Unobserved safe methods
/// (`query`) stay refused until reviewed in.
pub(crate) const MAP_METHOD_ALLOWLIST: &[(&str, &str)] = &[(
    "get_ptr",
    "read-only lookup; the result is taint-tracked and only deref-copied",
)];

/// Combinators allowed on counted-rooted chains, with reasons.
/// `map` is the copy-out combinator and additionally requires the
/// exact `|row| unsafe { *row }` closure over a `get_ptr` result
/// ([`is_copy_out_map`]); the predicates expose no pointer;
/// `unwrap_or_default` additionally requires a copy-out chain
/// ([`is_copy_out_chain`]).
pub(crate) const CHAIN_ALLOWLIST: &[(&str, &str)] = &[
    (
        "map",
        "copy-out over get_ptr only; the closure must deref-copy its single param",
    ),
    ("is_some", "existence predicate; exposes no pointer"),
    (
        "is_err",
        "fallibility predicate on a mutating-op result; exposes no pointer",
    ),
    (
        "is_ok",
        "success predicate on a mutating-op result; exposes no pointer",
    ),
    (
        "unwrap_or_default",
        "defaulting combinator over a copy-out chain only",
    ),
];

/// Raw BPF helpers allowed in the counted scope, with reasons.
/// Every other `bpf_*` path refuses, including through aliases.
pub(crate) const BPF_HELPER_ALLOWLIST: &[(&str, &str)] = &[
    (
        "bpf_get_current_pid_tgid",
        "infallible context read; touches no map",
    ),
    (
        "bpf_probe_read_user_buf",
        "read-only user-memory copy; failure is handled at the call site, no count channel",
    ),
];

/// Identifier names mentioned by a node (member names excluded).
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

/// First counted ident mentioned by an expression, including inside
/// macro token streams (which syn's visitor cannot enter).
pub(crate) fn arg_mentions_map(expr: &Expr) -> Option<String> {
    let mut visitor = Mentioned::default();
    visitor.visit_expr(expr);
    for name in COUNTED_MAPS {
        if visitor.names.contains(name) {
            return Some(name.to_string());
        }
    }
    struct MacroProbe {
        found: Option<String>,
    }
    impl<'ast> Visit<'ast> for MacroProbe {
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if self.found.is_none() {
                self.found = tokens_mention_counted(&node.tokens);
            }
        }
    }
    let mut probe = MacroProbe { found: None };
    probe.visit_expr(expr);
    probe.found
}

/// A counted ident inside a raw token stream, if any.
fn tokens_mention_counted(tokens: &proc_macro2::TokenStream) -> Option<String> {
    use proc_macro2::TokenTree;
    for tree in tokens.clone() {
        match tree {
            TokenTree::Ident(ident) => {
                let name = ident.to_string();
                if COUNTED_MAPS.contains(&name.as_str()) {
                    return Some(name);
                }
            }
            TokenTree::Group(group) => {
                if let Some(hit) = tokens_mention_counted(&group.stream()) {
                    return Some(hit);
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    None
}

/// The bare-ident root of a receiver chain (`a.b(c).d` -> `a`),
/// seeing through parens, references, fields, method calls,
/// `try`/`await` and indexing. A call or constructor root resolves
/// to the first counted ident it carries (the UFCS map argument, a
/// smuggled `&MAP`); anything else (casts, closures, literals)
/// stops with `None`: an opaque root is not a counted root.
pub(crate) fn chain_root(mut expr: &Expr) -> Option<String> {
    loop {
        expr = super::counted_tables::bare(expr);
        match expr {
            Expr::Path(path) if path.path.segments.len() == 1 => {
                return path
                    .path
                    .segments
                    .first()
                    .map(|segment| segment.ident.to_string());
            }
            Expr::Reference(reference) => expr = &reference.expr,
            Expr::Field(field) => expr = &field.base,
            Expr::MethodCall(call) => expr = &call.receiver,
            Expr::Call(_) | Expr::Struct(_) | Expr::Array(_) | Expr::Tuple(_) => {
                return arg_mentions_map(expr);
            }
            Expr::Try(inner) => expr = &inner.expr,
            Expr::Await(inner) => expr = &inner.base,
            Expr::Index(index) => expr = &index.expr,
            _ => return None,
        }
    }
}

/// True when an expression is a `get_ptr` lookup (method or UFCS
/// spelling): the only accepted base of a copy-out chain.
fn is_get_ptr_call(expr: &Expr) -> bool {
    match super::counted_tables::bare(expr) {
        Expr::MethodCall(call) => call.method == "get_ptr",
        Expr::Call(call) => {
            super::counted_tables::call_name(&call.func).as_deref() == Some("get_ptr")
        }
        _ => false,
    }
}

/// True when a closure is exactly `|param| unsafe { *param }`: one
/// untyped plain-ident parameter, a single-expression unsafe body
/// dereferencing exactly that parameter. No `move`, no types, no
/// extra statements — the production copy-out shape and nothing else.
pub(crate) fn is_copy_closure(expr: &Expr) -> bool {
    let Expr::Closure(closure) = super::counted_tables::bare(expr) else {
        return false;
    };
    if closure.movability.is_some() {
        return false;
    }
    if closure.inputs.len() != 1 {
        return false;
    }
    let Pat::Ident(binding) = &closure.inputs[0] else {
        return false;
    };
    if binding.by_ref.is_some() || binding.mutability.is_some() || binding.subpat.is_some() {
        return false;
    }
    let param = binding.ident.to_string();
    let Expr::Unsafe(block) = super::counted_tables::bare(&closure.body) else {
        return false;
    };
    if block.block.stmts.len() != 1 {
        return false;
    }
    let Some(Stmt::Expr(tail, None)) = block.block.stmts.first() else {
        return false;
    };
    match super::counted_tables::bare(tail) {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => matches!(
            super::counted_tables::bare(&unary.expr),
            Expr::Path(path)
                if path.path.segments.len() == 1 && path.path.segments[0].ident == param
        ),
        _ => false,
    }
}

/// True when a method call is the accepted copy-out: `.map(one
/// copy closure)` over a `get_ptr` result.
pub(crate) fn is_copy_out_map(call: &syn::ExprMethodCall) -> bool {
    call.method == "map"
        && call.args.len() == 1
        && is_get_ptr_call(&call.receiver)
        && call.args.first().is_some_and(is_copy_closure)
}

/// Check a chain combinator on a counted-rooted chain: `None`
/// passes, `Some(reason)` refuses. `map` requires the exact
/// copy-out shape; the predicates require empty arities;
/// `unwrap_or_default` requires a copy-out receiver. Anything
/// outside [`CHAIN_ALLOWLIST`] refuses.
pub(crate) fn check_chain_call(method: &str, receiver: &Expr, args: &[&Expr]) -> Option<String> {
    if !CHAIN_ALLOWLIST
        .iter()
        .any(|(allowed, _)| *allowed == method)
    {
        return Some("not on the chain allowlist".to_string());
    }
    match method {
        "map" => {
            if args.len() != 1 {
                return Some("map takes exactly one closure".to_string());
            }
            if !is_get_ptr_call(receiver) {
                return Some("map over a non-get_ptr chain".to_string());
            }
            if !is_copy_closure(args[0]) {
                return Some("map closure must deref-copy its single param".to_string());
            }
            None
        }
        "is_some" | "is_err" | "is_ok" => {
            if !args.is_empty() {
                return Some(format!("{method} takes no arguments"));
            }
            None
        }
        "unwrap_or_default" => {
            if !args.is_empty() {
                return Some("unwrap_or_default takes no arguments".to_string());
            }
            if !is_copy_out_chain(receiver) {
                return Some("unwrap_or_default over a non-copy-out chain".to_string());
            }
            None
        }
        _ => Some("not on the chain allowlist".to_string()),
    }
}

/// True when an expression is a copy-out chain: `.map(copy)` over a
/// `get_ptr` result (one level; deeper combinators refuse).
pub(crate) fn is_copy_out_chain(expr: &Expr) -> bool {
    match super::counted_tables::bare(expr) {
        Expr::MethodCall(call) => is_copy_out_map(call),
        Expr::Call(call) => {
            // UFCS `Option::map(opt, closure)`.
            if super::counted_tables::call_name(&call.func).as_deref() != Some("map")
                || call.args.len() != 2
            {
                return false;
            }
            let mut args = call.args.iter();
            match (args.next(), args.next()) {
                (Some(receiver), Some(closure)) => {
                    is_get_ptr_call(receiver) && is_copy_closure(closure)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// A `bpf_*` helper path (last segment starts with lowercase
/// `bpf_`, the real-helper spelling; `BPF_*` flag constants never
/// match). Returns the helper name.
pub(crate) fn bpf_helper_name(path: &syn::Path) -> Option<String> {
    let last = path.segments.last()?.ident.to_string();
    last.starts_with("bpf_").then_some(last)
}

/// A `use` tree naming a non-allowlisted `bpf_*` helper (any
/// segment, including through `as` aliases — the leaf, not the
/// alias, decides). Glob imports cannot alias and are allowed: the
/// call sites they enable still spell the real helper name (caught
/// at the path) or pass a counted ident (caught as a handoff).
pub(crate) fn check_use_tree(tree: &syn::UseTree) -> Option<String> {
    fn walk(tree: &syn::UseTree, out: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                let name = path.ident.to_string();
                if name.starts_with("bpf_")
                    && !BPF_HELPER_ALLOWLIST
                        .iter()
                        .any(|(allowed, _)| *allowed == name)
                {
                    out.push(name);
                }
                walk(&path.tree, out);
            }
            syn::UseTree::Name(name) => {
                let ident = name.ident.to_string();
                if ident.starts_with("bpf_")
                    && !BPF_HELPER_ALLOWLIST
                        .iter()
                        .any(|(allowed, _)| *allowed == ident)
                {
                    out.push(ident);
                }
            }
            syn::UseTree::Rename(rename) => {
                let ident = rename.ident.to_string();
                if ident.starts_with("bpf_")
                    && !BPF_HELPER_ALLOWLIST
                        .iter()
                        .any(|(allowed, _)| *allowed == ident)
                {
                    out.push(ident);
                }
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    walk(item, out);
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(tree, &mut hits);
    hits.into_iter().next()
}
