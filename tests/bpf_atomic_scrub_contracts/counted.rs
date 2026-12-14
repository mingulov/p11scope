//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counted-helper construction pins for the info/discovery BPF paths.
//!
//! Design (construction, not inference): every mutating map op and
//! every ringbuf reserve on the counted paths runs inside an
//! always-inline helper that performs the op and counts the failure
//! in one place. The checker therefore infers nothing:
//!
//! - a structural rule: a raw `.insert`/`.remove`/`.reserve` on a
//!   counted map is forbidden outside the helper bodies and an
//!   exact (function, statement-shape) allowlist whose entries each
//!   carry their reason. No macros may appear in the counted scope
//!   (there are none today), and counted-map idents may not appear
//!   in `main.rs` outside the reserve helper and the map
//!   definitions. Receivers are matched structurally but never
//!   resolved through aliases: in the counted file the method name
//!   alone triggers the rule, so rebinding the map changes nothing
//!   about the verdict.
//! - an occurrence census: per function, the exact ordered sequence
//!   of lifecycle-helper calls, evidence-bump calls (with their
//!   literal counter) and allowlisted raw ops. No dedupe: deleting
//!   one of three identical deletes changes the sequence.
//! - exact helper-body pins: bespoke structural verifiers pin every
//!   statement of the counted helpers (counter id and failure arm
//!   are string literals in the verifier), plus the
//!   `#[inline(always)]` attribute that makes them zero-cost. The
//!   two outlined drain routines (`live_pop`, `scrub_info_exit`)
//!   are pinned the same way so an arm or guard flip fails here.
//!
//! Scope: `crates/ebpf/src/inventory_info.rs` in full, plus
//! `reserve_discovery` in `crates/ebpf/src/main.rs`. Other maps
//! (events, usage, callers, journal, object) belong to other lanes
//! and their own checkers; the start-map scrub links in
//! `tests/bpf_start_maps.toml` cover the scrub property separately.

use std::collections::{BTreeMap, HashSet};
use syn::{Block, Expr, Item, Stmt};

use super::counted_bodies::{
    verify_exit_retire_counted, verify_info_reserve_counted, verify_live_pop,
    verify_reserve_discovery, verify_scrub_info_exit, verify_stash_info_counted,
};
use super::{read_source, repo_root};

const INFO_RS: &str = "crates/ebpf/src/inventory_info.rs";
const MAIN_RS: &str = "crates/ebpf/src/main.rs";

/// The counted maps: the only map idents the construction covers.
const COUNTED_MAPS: [&str; 4] = ["INFO_START", "INFO_LIVE", "INFO", "DISCOVERY"];

/// The counted helpers as (short file, function). Raw mutating ops
/// may appear inside these bodies (pinned exactly) and nowhere else
/// except the allowlist below.
const COUNTED_HELPERS: [(&str, &str); 4] = [
    ("inventory_info.rs", "stash_info_counted"),
    ("inventory_info.rs", "exit_retire_counted"),
    ("inventory_info.rs", "info_reserve_counted"),
    ("main.rs", "reserve_discovery"),
];

/// Lifecycle calls censused per function, in order. Intra-file
/// dispatch plus the counted helpers; other-lane calls (usage
/// entry, adapters, FFI) are out of scope.
const LIFECYCLE_CALLS: [&str; 7] = [
    "info_entry",
    "stash_info_entry",
    "emit_info_record",
    "live_pop",
    "stash_info_counted",
    "exit_retire_counted",
    "info_reserve_counted",
];

/// Bump calls censused per function with their literal counter.
const BUMP_CALLS: [&str; 3] = ["bump_info_evidence", "bump_produced", "bump_usage_evidence"];

/// Mutating map methods. `get`/`get_ptr` are reads; `submit` and
/// `discard` cannot fail; evidence bumps go through the atomic
/// sink (covered by the atomicity checker, not here).
const RAW_METHODS: [&str; 3] = ["insert", "remove", "reserve"];

/// The raw BPF helpers the method forms lower to. A direct call or
/// function-pointer mention in the counted files would bypass the
/// construction, so it is refused anywhere in scope.
const RAW_HELPERS: [&str; 3] = [
    "bpf_map_update_elem",
    "bpf_map_delete_elem",
    "bpf_ringbuf_reserve",
];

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
struct AllowEntry {
    func: &'static str,
    map: &'static str,
    method: &'static str,
    args: &'static [&'static str],
    reason: &'static str,
}

/// The raw-op allowlist. Each entry is a raw mutating op the
/// construction deliberately leaves uncounted; the census pins how
/// many times each occurs.
const ALLOWLIST: [AllowEntry; 5] = [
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
fn ident_of(expr: &Expr) -> Option<String> {
    match bare(expr) {
        Expr::Path(path) if path.path.segments.len() == 1 => {
            path.path.segments.first().map(|s| s.ident.to_string())
        }
        _ => None,
    }
}

/// An argument shape: `&name`, `name`, `*name`, an integer literal
/// or a dotted member path. `None` refuses (fail closed).
fn arg_shape(expr: &Expr) -> Option<String> {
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
fn member_text(member: &syn::Member) -> Option<String> {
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

struct CensusWalk {
    func: String,
    in_helper: bool,
    occs: Vec<OccKind>,
    violations: Vec<String>,
}

impl CensusWalk {
    fn voces(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.voce(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.voce(diverge);
                    }
                }
            }
            Stmt::Expr(expr, _) => self.voce(expr),
            Stmt::Item(item) => self.vitem(item),
            Stmt::Macro(_) => self
                .violations
                .push(format!("{}: macro in counted scope", self.func)),
        }
    }

    fn vitem(&mut self, item: &Item) {
        match item {
            Item::Fn(func) => {
                self.violations.push(format!(
                    "{}: nested item {} in counted scope",
                    self.func, func.sig.ident
                ));
            }
            Item::Macro(_) | Item::Verbatim(_) => self
                .violations
                .push(format!("{}: macro in counted scope", self.func)),
            _ => {}
        }
    }

    fn voce(&mut self, expr: &Expr) {
        match expr {
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                if RAW_METHODS.contains(&method.as_str()) {
                    let map = ident_of(&call.receiver).unwrap_or_default();
                    self.occs.push(OccKind::Raw {
                        map: map.clone(),
                        op: method.clone(),
                    });
                    if !self.in_helper && !self.allowlisted(&map, &method, &call.args) {
                        self.violations.push(format!(
                            "{}: raw {map}.{method} outside helpers and allowlist",
                            self.func
                        ));
                    }
                } else if BUMP_CALLS.contains(&method.as_str()) {
                    // Bumps are free calls in real code, but a
                    // method-shaped bump must still name its cell.
                    self.vbump(&call.args);
                }
                self.voce(&call.receiver);
                for arg in &call.args {
                    self.voce(arg);
                }
            }
            Expr::Call(call) => {
                if let Some(name) = call_name(&call.func) {
                    if LIFECYCLE_CALLS.contains(&name.as_str()) {
                        self.occs.push(OccKind::Call(name));
                    } else if BUMP_CALLS.contains(&name.as_str()) {
                        self.vbump(&call.args);
                    }
                }
                self.voce(&call.func);
                for arg in &call.args {
                    self.voce(arg);
                }
            }
            Expr::Macro(_) | Expr::Verbatim(_) => self
                .violations
                .push(format!("{}: macro in counted scope", self.func)),
            _ => syn::visit::visit_expr(&mut VoiceVisitor(self), expr),
        }
    }

    /// A raw op is allowlisted only when its (function, map,
    /// method, argument shapes) row exists with its reason.
    fn allowlisted(
        &self,
        map: &str,
        method: &str,
        args: &syn::punctuated::Punctuated<Expr, syn::token::Comma>,
    ) -> bool {
        let mut shapes = Vec::new();
        for arg in args {
            match arg_shape(arg) {
                Some(shape) => shapes.push(shape),
                None => return false,
            }
        }
        ALLOWLIST.iter().any(|entry| {
            entry.func == self.func
                && entry.map == map
                && entry.method == method
                && entry.args == shapes.as_slice()
        })
    }

    fn vbump(&mut self, args: &syn::punctuated::Punctuated<Expr, syn::token::Comma>) {
        let mut arg = args.iter();
        let cell = match (arg.next(), arg.next()) {
            (Some(Expr::Path(path)), None) => path_text(&path.path),
            _ => None,
        };
        match cell {
            Some(cell) => self.occs.push(OccKind::Bump(cell)),
            None => self.violations.push(format!(
                "{}: bump call must name its counter literally",
                self.func
            )),
        }
    }
}

/// Fallback visitor: recurse structurally into every expression the
/// census does not classify, so no nested call or raw op hides.
struct VoiceVisitor<'w>(&'w mut CensusWalk);

impl<'ast> syn::visit::Visit<'ast> for VoiceVisitor<'_> {
    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            // Classified nodes recurse through the census walker so
            // their occurrences record in source order.
            Expr::MethodCall(_) | Expr::Call(_) | Expr::Macro(_) => self.0.voce(node),
            _ => syn::visit::visit_expr(self, node),
        }
    }
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        self.0.voces(node);
    }
    fn visit_macro(&mut self, _node: &'ast syn::Macro) {
        self.0
            .violations
            .push(format!("{}: macro in counted scope", self.0.func));
    }
    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(last) = node.segments.last()
            && RAW_HELPERS.contains(&last.ident.to_string().as_str())
        {
            self.0.violations.push(format!(
                "{}: raw helper {} in counted scope",
                self.0.func, last.ident
            ));
        }
        syn::visit::visit_path(self, node);
    }
}

/// A `use` that names a raw helper (including an alias) would let a
/// later call dodge the path rule, so it refuses too.
fn raw_helper_in_use(tree: &syn::UseTree) -> Option<String> {
    match tree {
        syn::UseTree::Path(path) => {
            let text = path.ident.to_string();
            if RAW_HELPERS.contains(&text.as_str()) {
                Some(text)
            } else {
                raw_helper_in_use(&path.tree)
            }
        }
        syn::UseTree::Name(name) => {
            let text = name.ident.to_string();
            RAW_HELPERS.contains(&text.as_str()).then_some(text)
        }
        syn::UseTree::Rename(rename) => {
            let text = rename.ident.to_string();
            RAW_HELPERS.contains(&text.as_str()).then_some(text)
        }
        syn::UseTree::Glob(_) => None,
        syn::UseTree::Group(group) => group.items.iter().find_map(raw_helper_in_use),
    }
}

/// The per-function occurrence census of one file: every `fn`,
/// impl method and trait default in source order, each with its
/// ordered occurrences. Duplicate function names are refused: the
/// census pins one sequence per name, so two bodies under one name
/// cannot silently shadow each other. Nested items, macros and
/// verbatim items are refused the same way.
pub(crate) fn census_file(
    text: &str,
    file: &str,
    helpers: &HashSet<String>,
) -> (BTreeMap<String, Vec<OccKind>>, Vec<String>) {
    let parsed: syn::File =
        syn::parse_str(text).unwrap_or_else(|err| panic!("parse {file}: {err}"));
    let mut census = BTreeMap::new();
    let mut violations = Vec::new();
    let mut seen = HashSet::new();
    fn walk_items(
        items: &[Item],
        prefix: &str,
        file: &str,
        helpers: &HashSet<String>,
        census: &mut BTreeMap<String, Vec<OccKind>>,
        violations: &mut Vec<String>,
        seen: &mut HashSet<String>,
    ) {
        fn walk_body(
            name: String,
            block: &Block,
            _file: &str,
            helpers: &HashSet<String>,
            census: &mut BTreeMap<String, Vec<OccKind>>,
            violations: &mut Vec<String>,
        ) {
            let mut walk = CensusWalk {
                func: name.clone(),
                in_helper: helpers.contains(&name),
                occs: Vec::new(),
                violations: Vec::new(),
            };
            for stmt in &block.stmts {
                walk.voces(stmt);
            }
            if !helpers.contains(&name) {
                census.insert(name, walk.occs);
            }
            // Helper bodies are pinned exactly, not censused; their
            // occurrences still must not violate the lexical rule.
            violations.extend(walk.violations);
        }
        for item in items {
            match item {
                Item::Fn(func) => {
                    let name = format!("{prefix}{}", func.sig.ident);
                    if !seen.insert(name.clone()) {
                        violations.push(format!("{file}: duplicate function {name}"));
                        continue;
                    }
                    walk_body(name, &func.block, file, helpers, census, violations);
                }
                Item::Impl(block) => {
                    for inner in &block.items {
                        if let syn::ImplItem::Fn(method) = inner {
                            let name = format!("{prefix}{}", method.sig.ident);
                            if !seen.insert(name.clone()) {
                                violations.push(format!("{file}: duplicate function {name}"));
                                continue;
                            }
                            walk_body(name, &method.block, file, helpers, census, violations);
                        }
                    }
                }
                Item::Mod(module) => {
                    if let Some((_, content)) = &module.content {
                        walk_items(
                            content,
                            &format!("{prefix}{}::", module.ident),
                            file,
                            helpers,
                            census,
                            violations,
                            seen,
                        );
                    }
                }
                Item::Trait(tr) => {
                    for inner in &tr.items {
                        if let syn::TraitItem::Fn(method) = inner
                            && let Some(default) = &method.default
                        {
                            let name = format!("{prefix}{}", method.sig.ident);
                            if !seen.insert(name.clone()) {
                                violations.push(format!("{file}: duplicate function {name}"));
                                continue;
                            }
                            walk_body(name, default, file, helpers, census, violations);
                        }
                    }
                }
                Item::Use(use_) => {
                    if let Some(name) = raw_helper_in_use(&use_.tree) {
                        violations
                            .push(format!("{file}: use of raw helper {name} in counted scope"));
                    }
                }
                Item::Static(_)
                | Item::Const(_)
                | Item::Type(_)
                | Item::Struct(_)
                | Item::Enum(_)
                | Item::Union(_)
                | Item::ExternCrate(_)
                | Item::ForeignMod(_) => {}
                _ => violations.push(format!("{file}: unhandled item in counted scope")),
            }
        }
    }
    walk_items(
        &parsed.items,
        "",
        file,
        helpers,
        &mut census,
        &mut violations,
        &mut seen,
    );
    (census, violations)
}

// Exact body pins live in [`super::counted_bodies`]: bespoke
// structural verifiers, one per counted helper and drain routine.

// ---------------------------------------------------------------------------
// Expected occurrence census.
// ---------------------------------------------------------------------------

/// The pinned per-function occurrence census of
/// `crates/ebpf/src/inventory_info.rs`, in source order per
/// function, with no dedupe: deleting one of three identical
/// deletes changes `p11_info_return`'s sequence. Every non-helper
/// function appears, including empty ones, so a new function or a
/// smuggled call fails here. The three counted helpers are pinned
/// by their body verifiers instead and never appear.
fn expected_census() -> BTreeMap<String, Vec<OccKind>> {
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

fn info_helpers() -> HashSet<String> {
    COUNTED_HELPERS
        .iter()
        .filter(|(file, _)| *file == "inventory_info.rs")
        .map(|(_, name)| name.to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// The main.rs ident sweep: the counted four live in
// inventory_info.rs (defs) and nowhere in main.rs except the
// reserve helper. Comments and strings never lex as idents, so
// prose mentions cannot trip or dodge the rule.
// ---------------------------------------------------------------------------

use proc_macro2::{Delimiter, TokenStream, TokenTree};

struct Sweep {
    bad: Vec<String>,
    reserve: Option<syn::ItemFn>,
    reserve_defs: usize,
}

/// Walk one token level. `ctx` is the enclosing function name;
/// `pending` names the function whose body brace is still ahead.
fn sweep_level(tokens: &[TokenTree], ctx: &Option<String>, sweep: &mut Sweep) {
    let mut index = 0;
    let mut pending: Option<String> = None;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) if ident == "fn" => {
                if let Some(TokenTree::Ident(name)) = tokens.get(index + 1) {
                    pending = Some(name.to_string());
                    if name == "reserve_discovery" {
                        sweep.reserve_defs += 1;
                        if sweep.reserve_defs > 1 {
                            sweep.bad.push(
                                "main.rs: duplicate reserve_discovery definition".to_string(),
                            );
                        }
                    }
                    index += 1;
                }
            }
            TokenTree::Ident(ident)
                if ident == "static"
                    && matches!(tokens.get(index + 1), Some(TokenTree::Ident(name))
                        if COUNTED_MAPS.contains(&name.to_string().as_str())) =>
            {
                if ctx.is_some() {
                    sweep.bad.push(format!(
                        "main.rs:{}: local static of a counted map",
                        ident.span().start().line
                    ));
                }
                // The definition occurrence itself: skip both tokens.
                index += 1;
            }
            TokenTree::Ident(ident) if COUNTED_MAPS.contains(&ident.to_string().as_str()) => {
                let in_reserve = ctx.as_deref() == Some("reserve_discovery");
                if !in_reserve {
                    sweep.bad.push(format!(
                        "main.rs:{}: counted ident `{ident}` outside reserve_discovery",
                        ident.span().start().line
                    ));
                }
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                match pending.take() {
                    Some(name) => {
                        if name == "reserve_discovery" && ctx.is_none() {
                            sweep.reserve = Some(extract_reserve(tokens, index));
                        }
                        if ctx.is_some() {
                            sweep.bad.push(format!(
                                "main.rs:{}: nested fn {name} in counted scope",
                                group.span().start().line
                            ));
                        }
                        sweep_group(group, &Some(name), sweep);
                    }
                    None => sweep_group(group, ctx, sweep),
                }
            }
            TokenTree::Group(group) => sweep_group(group, ctx, sweep),
            _ => {}
        }
        index += 1;
    }
}

fn sweep_group(group: &proc_macro2::Group, ctx: &Option<String>, sweep: &mut Sweep) {
    let nested: Vec<TokenTree> = group.stream().into_iter().collect();
    sweep_level(&nested, ctx, sweep);
}

/// Reconstruct `reserve_discovery` with its attributes from the
/// lexed tokens: scan back past the signature to the `fn`, then
/// over the `#[..]` groups before it, then parse the whole item.
fn extract_reserve(tokens: &[TokenTree], brace_index: usize) -> syn::ItemFn {
    let mut fn_index = brace_index;
    while fn_index > 0 {
        if matches!(&tokens[fn_index], TokenTree::Ident(ident) if ident == "reserve_discovery") {
            fn_index -= 1;
            break;
        }
        fn_index -= 1;
    }
    let mut start = fn_index;
    while start >= 2 {
        let attr = matches!(&tokens[start - 2], TokenTree::Punct(mark) if mark.as_char() == '#')
            && matches!(&tokens[start - 1], TokenTree::Group(group)
                if group.delimiter() == Delimiter::Bracket);
        if !attr {
            break;
        }
        start -= 2;
    }
    let slice: TokenStream = tokens[start..=brace_index].iter().cloned().collect();
    syn::parse_str(&slice.to_string())
        .unwrap_or_else(|err| panic!("parse reserve_discovery: {err}"))
}

/// Sweep `main.rs` for the counted idents and extract the reserve
/// helper: (violations, helper or `None` when absent).
pub(crate) fn sweep_main(text: &str) -> (Vec<String>, Option<syn::ItemFn>) {
    let stream: TokenStream = text
        .parse()
        .unwrap_or_else(|err| panic!("lex main.rs: {err}"));
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut sweep = Sweep {
        bad: Vec::new(),
        reserve: None,
        reserve_defs: 0,
    };
    sweep_level(&tokens, &None, &mut sweep);
    if sweep.reserve_defs == 0 {
        sweep
            .bad
            .push("main.rs: reserve_discovery is missing".to_string());
    }
    (sweep.bad, sweep.reserve)
}

fn find_fn<'a>(file: &'a syn::File, name: &str) -> Option<&'a syn::ItemFn> {
    file.items.iter().find_map(|item| match item {
        Item::Fn(func) if func.sig.ident == name => Some(func),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Green tests.
// ---------------------------------------------------------------------------

#[test]
fn counted_census_matches() {
    let root = repo_root();
    let text = read_source(&root, INFO_RS);
    let (census, violations) = census_file(&text, "inventory_info.rs", &info_helpers());
    assert!(violations.is_empty(), "lexical violations: {violations:#?}");
    assert_eq!(census, expected_census(), "occurrence census drifted");
}

#[test]
fn counted_bodies_pinned() {
    let root = repo_root();
    let text = read_source(&root, INFO_RS);
    let file: syn::File =
        syn::parse_str(&text).unwrap_or_else(|err| panic!("parse inventory_info.rs: {err}"));
    let mut bad = Vec::new();
    for (name, verify) in [
        (
            "stash_info_counted",
            verify_stash_info_counted as fn(&syn::ItemFn) -> Vec<String>,
        ),
        ("exit_retire_counted", verify_exit_retire_counted),
        ("info_reserve_counted", verify_info_reserve_counted),
        ("live_pop", verify_live_pop),
        ("scrub_info_exit", verify_scrub_info_exit),
    ] {
        match find_fn(&file, name) {
            Some(func) => bad.extend(verify(func)),
            None => bad.push(format!("inventory_info.rs: {name} is missing")),
        }
    }
    assert!(bad.is_empty(), "body pins failed: {bad:#?}");
}

#[test]
fn counted_main_sweep_clean() {
    assert!(
        COUNTED_HELPERS.contains(&("main.rs", "reserve_discovery")),
        "the main.rs helper row drifted"
    );
    let root = repo_root();
    let text = read_source(&root, MAIN_RS);
    let (violations, reserve) = sweep_main(&text);
    assert!(violations.is_empty(), "main.rs sweep: {violations:#?}");
    let reserve = reserve.expect("reserve_discovery extracted");
    let bad = verify_reserve_discovery(&reserve);
    assert!(bad.is_empty(), "reserve_discovery pin: {bad:#?}");
}

/// Every allowlist entry carries its reason and is exercised by
/// the census: a stale entry (shape gone from the code) fails
/// here rather than lingering as dead permission.
#[test]
fn counted_allowlist_justified() {
    let root = repo_root();
    let text = read_source(&root, INFO_RS);
    let (census, violations) = census_file(&text, "inventory_info.rs", &info_helpers());
    assert!(violations.is_empty(), "lexical violations: {violations:#?}");
    for entry in ALLOWLIST {
        assert!(
            !entry.reason.is_empty(),
            "{}: allowlist entry lost its reason",
            entry.func
        );
        let occs = census
            .get(entry.func)
            .unwrap_or_else(|| panic!("{}: allowlist function left the census", entry.func));
        assert!(
            occs.iter().any(|occ| matches!(occ,
                OccKind::Raw { map, op } if map == entry.map && op == entry.method)),
            "{}: allowlist entry {:?}.{} is stale",
            entry.func,
            entry.map,
            entry.method
        );
    }
}
