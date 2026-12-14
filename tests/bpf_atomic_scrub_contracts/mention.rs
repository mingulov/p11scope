//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counted-map mention confinement: any mention of a counted map
//! identifier anywhere in the BPF crate outside the counted helper
//! bodies (and the justified rows) is refused, whatever the syntax.
//! Method call, UFCS, path, fn pointer, macro, cast, use-tree,
//! const initializer, cross-file handoff — the mention collector
//! sees the identifier and the pinned table drifts.
//!
//! Three cooperating rules:
//! - the mention table ([`expected_mentions`]): every counted-ident
//!   mention outside helper bodies as `(file::func) -> ordered
//!   (ident, role, detail)` rows with no dedupe. A new, moved,
//!   removed or reworded mention drifts the table.
//! - the operation rules (called from the census walker): mutating
//!   map methods (method or UFCS spelling) refuse outside helpers
//!   and the reasoned allowlist; any other map method or chain
//!   combinator not on the explicit allowlists refuses; a counted
//!   ident passed as a call argument (the cross-file handoff)
//!   refuses; `bpf_*` helper paths not on the explicit helper
//!   allowlist refuse, including through `use ... as` aliases.
//! - the item rules: unknown item shapes (in-body `impl`/`mod`/
//!   `trait`/..., top-level `extern` blocks) refuse; `const`/
//!   `static` initializers are walked for helper paths so a
//!   function-pointer alias cannot hide there.
//!
//! Allowlist discipline: every entry names a production use and its
//! reason. An unobserved-but-safe spelling (e.g. `query`,
//! `is_none`) stays refused until a review adds it with a RED
//! control — fail closed, never fail open.

use std::collections::{BTreeMap, HashSet};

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

/// A single counted-ident mention: where it is, what it is, and the
/// normalized source text that pins it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Mention {
    pub(crate) file: String,
    pub(crate) func: String,
    pub(crate) ident: String,
    pub(crate) role: String,
    pub(crate) detail: String,
}

/// The expected mention table: `file::func -> ordered (ident,
/// role, detail)` rows with no dedupe. Every row names a production
/// mention outside the counted helper bodies (which the body pins
/// cover instead). Roles: `def` (the static definition),
/// `recv:<method>` (method receiver), `arg:<callee>` (call
/// argument — none today: any cross-file handoff drifts),
/// `use`/`attr`/`item`/`macro`/`other:*` (none today).
/// Reviewed collector output: 15 mentions, all reads or
/// allowlisted ops. `arg:*` has zero rows (any cross-file handoff
/// drifts); `use`/`attr`/`item`/`macro`/`other:*` have zero rows;
/// every other file has zero rows.
fn expected_mentions() -> BTreeMap<String, Vec<(String, String, String)>> {
    BTreeMap::from([
        (
            "inventory_info.rs::".to_string(),
            vec![
                (
                    "INFO_START".to_string(),
                    "def".to_string(),
                    "static INFO_START : HashMap<StartKey, InfoStart> = HashMap::with_max_entries(1024, 0) ;"
                        .to_string(),
                ),
                (
                    "INFO_LIVE".to_string(),
                    "def".to_string(),
                    "static INFO_LIVE : HashMap<StartKey, InfoLiveSet> = HashMap::with_max_entries(1024, 0) ;"
                        .to_string(),
                ),
                (
                    "INFO".to_string(),
                    "def".to_string(),
                    "static INFO : RingBuf = RingBuf::with_byte_size(INVENTORY_INFO_BYTES, 0) ;"
                        .to_string(),
                ),
            ],
        ),
        (
            "inventory_info.rs::live_pop".to_string(),
            vec![
                (
                    "INFO_LIVE".to_string(),
                    "recv:get_ptr".to_string(),
                    "INFO_LIVE.get_ptr(&key)".to_string(),
                ),
                (
                    "INFO_LIVE".to_string(),
                    "recv:remove".to_string(),
                    "INFO_LIVE.remove(&key)".to_string(),
                ),
                (
                    "INFO_LIVE".to_string(),
                    "recv:insert".to_string(),
                    "INFO_LIVE.insert(&key, &set, 0)".to_string(),
                ),
            ],
        ),
        (
            "inventory_info.rs::p11_info_return".to_string(),
            vec![
                (
                    "INFO_START".to_string(),
                    "recv:remove".to_string(),
                    "INFO_START.remove(&key)".to_string(),
                ),
                (
                    "INFO_START".to_string(),
                    "recv:remove".to_string(),
                    "INFO_START.remove(&key)".to_string(),
                ),
                (
                    "INFO_START".to_string(),
                    "recv:get_ptr".to_string(),
                    "INFO_START.get_ptr(&key)".to_string(),
                ),
                (
                    "INFO_START".to_string(),
                    "recv:remove".to_string(),
                    "INFO_START.remove(&key)".to_string(),
                ),
            ],
        ),
        (
            "inventory_info.rs::scrub_info_exit".to_string(),
            vec![
                (
                    "INFO_LIVE".to_string(),
                    "recv:get_ptr".to_string(),
                    "INFO_LIVE.get_ptr(&key)".to_string(),
                ),
                (
                    "INFO_LIVE".to_string(),
                    "recv:remove".to_string(),
                    "INFO_LIVE.remove(&key)".to_string(),
                ),
            ],
        ),
        (
            "inventory_info.rs::stash_info_entry".to_string(),
            vec![(
                "INFO_START".to_string(),
                "recv:remove".to_string(),
                "INFO_START.remove(&key)".to_string(),
            )],
        ),
        (
            "main.rs::".to_string(),
            vec![
                (
                    "DISCOVERY".to_string(),
                    "def".to_string(),
                    "static DISCOVERY : RingBuf = RingBuf::with_byte_size(INVENTORY_DISCOVERY_BYTES, 0) ;"
                        .to_string(),
                ),
                (
                    "DISCOVERY".to_string(),
                    "def".to_string(),
                    "static DISCOVERY : RingBuf = RingBuf::with_byte_size(DISCOVERY_BYTES, 0) ;"
                        .to_string(),
                ),
            ],
        ),
    ])
}

/// True when a path segment names a counted map.
pub(crate) fn counted_segment(path: &syn::Path) -> Option<String> {
    for segment in &path.segments {
        let name = segment.ident.to_string();
        if COUNTED_MAPS.contains(&name.as_str()) {
            return Some(name);
        }
    }
    None
}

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

/// True when an expression is a copy-out value: a copy-out chain,
/// or `unwrap_or_default` (no arguments) over one. The bound value
/// is owned data, never a pointer.
pub(crate) fn is_copy_out_value(expr: &Expr) -> bool {
    if is_copy_out_chain(expr) {
        return true;
    }
    match super::counted_tables::bare(expr) {
        Expr::MethodCall(call) => {
            call.method == "unwrap_or_default"
                && call.args.is_empty()
                && is_copy_out_chain(&call.receiver)
        }
        _ => false,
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

/// The counted helper rows as owned `(short file, function)` pairs.
pub(crate) fn counted_helper_set() -> HashSet<(String, String)> {
    super::counted::COUNTED_HELPERS
        .iter()
        .map(|(file, func)| (file.to_string(), func.to_string()))
        .collect()
}

/// Group mentions by `file::func`, preserving source order.
fn group_mentions(collected: &[Mention]) -> BTreeMap<String, Vec<(String, String, String)>> {
    let mut grouped: BTreeMap<String, Vec<(String, String, String)>> = BTreeMap::new();
    for mention in collected {
        grouped
            .entry(format!("{}::{}", mention.file, mention.func))
            .or_default()
            .push((
                mention.ident.clone(),
                mention.role.clone(),
                mention.detail.clone(),
            ));
    }
    grouped
}

/// Every counted-ident mention outside the helper bodies, exactly:
/// a new, moved, removed or reworded mention drifts this table.
/// Helper bodies are pinned by the body verifiers instead.
#[test]
fn counted_mentions_pinned() {
    let root = super::repo_root();
    let (files, problems) = super::scope::scope_files(&root);
    assert!(
        problems.is_empty(),
        "scope problems:\n  {}",
        problems.join("\n  ")
    );
    let collected = super::mention_collect::collect_mentions(&files, &counted_helper_set());
    let actual = group_mentions(&collected);
    let expected = expected_mentions();
    if actual != expected {
        let mut report = String::from("mention table drift:\n");
        let mut keys: Vec<&String> = actual.keys().chain(expected.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let have = actual.get(key);
            let want = expected.get(key);
            if have != want {
                report.push_str(&format!(
                    "  {key}:\n    have: {have:#?}\n    want: {want:#?}\n"
                ));
            }
        }
        panic!("{report}");
    }
}
