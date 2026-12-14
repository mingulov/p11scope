//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counted-construction tables: occurrence kinds, the reasoned raw-op
//! allowlist, the pinned per-function census, and the small AST shape
//! helpers the census walker and the body verifiers share.

use std::collections::BTreeMap;

use syn::Expr;

/// One censused occurrence, in source order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OccKind {
    /// A lifecycle-helper call by callee name.
    Call(String),
    /// A bump call with its literal counter path.
    Bump(String),
    /// An allowlisted raw op: map ident plus method.
    Raw { map: String, op: String },
}

/// A raw-op allowlist entry: the function plus the exact argument
/// shapes. Arguments print as `&name`, `name`, `*name`, `0`-style
/// literals or `member` paths; anything else refuses.
pub(crate) struct AllowEntry {
    pub(crate) func: &'static str,
    pub(crate) map: &'static str,
    pub(crate) method: &'static str,
    pub(crate) args: &'static [&'static str],
    pub(crate) reason: &'static str,
}

/// The raw-op allowlist. Each entry is a raw mutating op the
/// construction deliberately leaves uncounted; the census pins how
/// many times each occurs.
pub(crate) const ALLOWLIST: [AllowEntry; 5] = [
    AllowEntry {
        func: "live_pop",
        map: "INFO_LIVE",
        method: "remove",
        args: &["&key"],
        reason: "just-read key, sole writer, preallocated map: cannot fail",
    },
    AllowEntry {
        func: "live_pop",
        map: "INFO_LIVE",
        method: "insert",
        args: &["&key", "&set", "0"],
        reason: "just-read key, sole writer, preallocated map: cannot fail",
    },
    AllowEntry {
        func: "scrub_info_exit",
        map: "INFO_LIVE",
        method: "remove",
        args: &["&key"],
        reason: "retires the just-read set row: cannot fail",
    },
    AllowEntry {
        func: "stash_info_entry",
        map: "INFO_START",
        method: "remove",
        args: &["&key"],
        reason: "stale-row delete on the refused path: absent is normal, present cannot fail",
    },
    AllowEntry {
        func: "p11_info_return",
        map: "INFO_START",
        method: "remove",
        args: &["&key"],
        reason: "every return deletes its row: absent is normal, present cannot fail",
    },
];

/// Strip paren/group wrappers.
pub(crate) fn bare(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(paren) => expr = &paren.expr,
            Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

/// A plain path as `a :: b :: c`, or `None` when it carries generic
/// arguments (bump counters and map idents never do).
pub(crate) fn path_text(path: &syn::Path) -> Option<String> {
    let mut parts = Vec::new();
    for segment in &path.segments {
        if !matches!(segment.arguments, syn::PathArguments::None) {
            return None;
        }
        parts.push(segment.ident.to_string());
    }
    Some(parts.join(" :: "))
}

/// A bare ident, or `None`.
pub(crate) fn ident_of(expr: &Expr) -> Option<String> {
    match bare(expr) {
        Expr::Path(path) if path.path.segments.len() == 1 => {
            path.path.segments.first().map(|s| s.ident.to_string())
        }
        _ => None,
    }
}

/// An argument shape: `&name`, `name`, `*name`, an integer literal
/// or a dotted member path. `None` refuses (fail closed).
pub(crate) fn arg_shape(expr: &Expr) -> Option<String> {
    match bare(expr) {
        Expr::Reference(reference) => ident_of(&reference.expr).map(|name| format!("&{name}")),
        Expr::Path(_) => ident_of(expr),
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            ident_of(&unary.expr).map(|name| format!("*{name}"))
        }
        Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Int(int) => Some(int.base10_digits().to_string()),
            _ => None,
        },
        Expr::Field(field) => {
            let mut parts = vec![member_text(&field.member)?];
            let mut base = field.base.as_ref();
            loop {
                match bare(base) {
                    Expr::Field(inner) => {
                        parts.push(member_text(&inner.member)?);
                        base = inner.base.as_ref();
                    }
                    Expr::Path(_) => {
                        parts.push(ident_of(base)?);
                        break;
                    }
                    _ => return None,
                }
            }
            parts.reverse();
            Some(parts.join("."))
        }
        _ => None,
    }
}

/// A member access name: named or tuple index.
pub(crate) fn member_text(member: &syn::Member) -> Option<String> {
    match member {
        syn::Member::Named(ident) => Some(ident.to_string()),
        syn::Member::Unnamed(index) => Some(index.index.to_string()),
    }
}

/// Last path segment of a call func, if it is a plain path.
pub(crate) fn call_name(func: &Expr) -> Option<String> {
    match bare(func) {
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

/// The pinned per-function occurrence census of
/// `crates/ebpf/src/inventory_info.rs`, in source order per
/// function, with no dedupe: deleting one of three identical
/// deletes changes `p11_info_return`'s sequence. Every non-helper
/// function appears, including empty ones, so a new function or a
/// smuggled call fails here. The three counted helpers are pinned
/// by their body verifiers instead and never appear.
pub(crate) fn expected_census() -> BTreeMap<String, Vec<OccKind>> {
    use OccKind::{Bump, Call, Raw};
    let raw = |map: &str, op: &str| Raw {
        map: map.to_string(),
        op: op.to_string(),
    };
    BTreeMap::from([
        ("bump_info_evidence".to_string(), vec![]),
        ("live_key".to_string(), vec![]),
        (
            "live_pop".to_string(),
            vec![raw("INFO_LIVE", "remove"), raw("INFO_LIVE", "insert")],
        ),
        (
            "scrub_info_exit".to_string(),
            vec![
                Call("exit_retire_counted".to_string()),
                raw("INFO_LIVE", "remove"),
            ],
        ),
        ("read_bytes".to_string(), vec![]),
        (
            "p11_info_entry_lp64".to_string(),
            vec![Call("info_entry".to_string())],
        ),
        (
            "p11_info_entry_ia32".to_string(),
            vec![Call("info_entry".to_string())],
        ),
        (
            "info_entry".to_string(),
            vec![Call("stash_info_entry".to_string())],
        ),
        (
            "stash_info_entry".to_string(),
            vec![
                raw("INFO_START", "remove"),
                Call("stash_info_counted".to_string()),
            ],
        ),
        (
            "p11_info_return".to_string(),
            vec![
                Bump("p11scope_ebpf_common :: USAGE_EVIDENCE_INVALID_CONFIG".to_string()),
                Bump("p11scope_ebpf_common :: USAGE_EVIDENCE_INVALID_COOKIE".to_string()),
                raw("INFO_START", "remove"),
                Call("live_pop".to_string()),
                raw("INFO_START", "remove"),
                Call("live_pop".to_string()),
                raw("INFO_START", "remove"),
                Call("live_pop".to_string()),
                Bump("INFO_EVIDENCE_UNMATCHED_RETURNS".to_string()),
                Bump("INFO_EVIDENCE_STASH_MISMATCHES".to_string()),
                Bump("INFO_EVIDENCE_STASH_MISMATCHES".to_string()),
                Call("emit_info_record".to_string()),
                Call("emit_info_record".to_string()),
                Bump("INFO_EVIDENCE_STASH_MISMATCHES".to_string()),
            ],
        ),
        (
            "emit_info_record".to_string(),
            vec![
                Call("info_reserve_counted".to_string()),
                Bump("INFO_EVIDENCE_STASH_MISMATCHES".to_string()),
                Bump("PRODUCED_INFO".to_string()),
            ],
        ),
    ])
}
