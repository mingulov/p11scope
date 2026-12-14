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
use syn::visit::Visit;
use syn::{Block, Expr, Item, Stmt};

use super::counted_bodies::{
    verify_exit_retire_counted, verify_info_reserve_counted, verify_live_pop,
    verify_reserve_discovery, verify_scrub_info_exit, verify_stash_info_counted,
};
use super::counted_tables::{
    ALLOWLIST, OccKind, arg_shape, bare, call_name, expected_census, ident_of, member_text,
    path_text,
};
use super::mention::{
    BPF_HELPER_ALLOWLIST, CHAIN_ALLOWLIST, COUNTED_MAPS, MAP_METHOD_ALLOWLIST, MUTATING_METHODS,
};
use super::repo_root;

const INFO_RS: &str = "crates/ebpf/src/inventory_info.rs";
const MAIN_RS: &str = "crates/ebpf/src/main.rs";

/// The counted helpers as (short file, function). Raw mutating ops
/// may appear inside these bodies (pinned exactly) and nowhere else
/// except the allowlist below.
pub(crate) const COUNTED_HELPERS: [(&str, &str); 4] = [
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

/// Mutating map methods and raw helpers live in the mention
/// module: [`MUTATING_METHODS`] refuses outside helpers and the
/// allowlist, [`BPF_HELPER_ALLOWLIST`] is the fail-closed helper
/// allowlist. `submit` and `discard` take a reservation, never a
/// map ident, so no spelling of them can reach this rule; evidence
/// bumps go through the atomic sink (their semantics are covered by
/// the product count tests, not by a shape rule here).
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
                    "{}: nested item fn {} in counted scope",
                    self.func, func.sig.ident
                ));
            }
            Item::Use(item) => {
                // An in-body import cannot hide code, but a helper
                // alias would hide the helper's name at call sites.
                if let Some(helper) = super::mention::check_use_tree(&item.tree) {
                    self.violations.push(format!(
                        "{}: use of raw helper {helper} in counted scope (not on the helper allowlist)",
                        self.func
                    ));
                }
            }
            Item::Macro(_) | Item::Verbatim(_) => self
                .violations
                .push(format!("{}: macro in counted scope", self.func)),
            Item::Impl(_)
            | Item::Mod(_)
            | Item::Trait(_)
            | Item::Const(_)
            | Item::Static(_)
            | Item::Type(_)
            | Item::Struct(_)
            | Item::Enum(_)
            | Item::Union(_)
            | Item::ExternCrate(_)
            | Item::ForeignMod(_)
            | _ => self.violations.push(format!(
                "{}: nested item {} in counted scope",
                self.func,
                item_kind(item)
            )),
        }
    }

    fn voce(&mut self, expr: &Expr) {
        match expr {
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                if MUTATING_METHODS.contains(&method.as_str()) {
                    let direct = ident_of(&call.receiver);
                    let root = super::mention::chain_root(&call.receiver);
                    let map = direct.clone().or(root).unwrap_or_default();
                    // The allowlist matches the canonical spelling
                    // only (parens strip, `&MAP` does not): a
                    // reworded receiver refuses even when the
                    // (function, map, method, args) row would match.
                    let canonical = direct
                        .as_deref()
                        .is_some_and(|name| COUNTED_MAPS.contains(&name));
                    self.occs.push(OccKind::Raw {
                        map: map.clone(),
                        op: method.clone(),
                    });
                    if !self.in_helper
                        && !(canonical && self.allowlisted(&map, &method, &call.args))
                    {
                        self.violations.push(format!(
                            "{}: raw {map}.{method} outside helpers and allowlist",
                            self.func
                        ));
                    }
                } else if let Some(map) =
                    ident_of(&call.receiver).filter(|name| COUNTED_MAPS.contains(&name.as_str()))
                {
                    // A method directly on a counted map: only the
                    // read allowlist passes (`get_ptr`); `insert`
                    // et al are handled above, everything else
                    // (`get_ptr_mut`, `set`, `query`, ...) refuses.
                    if !MAP_METHOD_ALLOWLIST
                        .iter()
                        .any(|(allowed, _)| *allowed == method)
                    {
                        self.violations.push(format!(
                            "{}: unallowlisted map method {map}.{method}",
                            self.func
                        ));
                    }
                } else if let Some(root) = super::mention::chain_root(&call.receiver)
                    .filter(|name| COUNTED_MAPS.contains(&name.as_str()))
                {
                    // A combinator on a counted-rooted chain: only
                    // the chain allowlist passes, with its shape
                    // checks (copy-out closure, arities).
                    let args: Vec<&Expr> = call.args.iter().collect();
                    if !self.in_helper
                        && let Some(problem) =
                            super::mention::check_chain_call(&method, &call.receiver, &args)
                    {
                        self.violations.push(format!(
                            "{}: unallowlisted chain .{method}() on {root}: {problem}",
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
                // Any counted ident in the arguments routes by
                // callee: mutating UFCS refuses (the method spelling
                // is canonical and never allowlisted as UFCS),
                // `get_ptr` reads pass, chain combinators take the
                // chain checks, and anything else is a cross-file
                // handoff and refuses. A `bpf_*` callee is owned by
                // the path rule instead (one refusal per channel).
                let helper_callee = call_name(&call.func)
                    .as_deref()
                    .filter(|name| name.starts_with("bpf_"))
                    .map(str::to_string);
                // An allowlisted helper stays allowlisted only for
                // map-free arguments: a counted ident smuggled into
                // `bpf_probe_read_user_buf` hands map memory to a
                // helper the allowlist never reviewed for it.
                if let Some(helper) = &helper_callee
                    && BPF_HELPER_ALLOWLIST
                        .iter()
                        .any(|(allowed, _)| *allowed == helper)
                    && let Some(ident) = call.args.iter().find_map(super::mention::arg_mentions_map)
                    && !self.in_helper
                {
                    self.violations.push(format!(
                        "{}: counted map {ident} passed to {helper} outside helpers",
                        self.func
                    ));
                }
                if let Some(ident) = call.args.iter().find_map(super::mention::arg_mentions_map)
                    && !self.in_helper
                    && helper_callee.is_none()
                {
                    let callee = call_name(&call.func);
                    match callee.as_deref() {
                        Some(op) if MUTATING_METHODS.contains(&op) => {
                            self.occs.push(OccKind::Raw {
                                map: ident.clone(),
                                op: op.to_string(),
                            });
                            self.violations.push(format!(
                                "{}: raw {ident}.{op} outside helpers and allowlist (UFCS spelling)",
                                self.func
                            ));
                        }
                        Some(op)
                            if MAP_METHOD_ALLOWLIST
                                .iter()
                                .any(|(allowed, _)| *allowed == op) => {}
                        Some(chain)
                            if CHAIN_ALLOWLIST.iter().any(|(allowed, _)| *allowed == chain) =>
                        {
                            let mut args = call.args.iter();
                            let receiver = args.next();
                            let rest: Vec<&Expr> = args.collect();
                            let problem = match receiver {
                                Some(receiver) => {
                                    super::mention::check_chain_call(chain, receiver, &rest)
                                }
                                None => Some("missing receiver".to_string()),
                            };
                            if let Some(problem) = problem {
                                self.violations.push(format!(
                                    "{}: unallowlisted chain .{chain}() on {ident}: {problem}",
                                    self.func
                                ));
                            }
                        }
                        _ => {
                            self.violations.push(format!(
                                "{}: counted map {ident} handed to {} outside helpers",
                                self.func,
                                callee.as_deref().unwrap_or("<expr>")
                            ));
                        }
                    }
                }
                self.voce(&call.func);
                for arg in &call.args {
                    self.voce(arg);
                }
            }
            Expr::Field(field) => {
                // A member of a counted map: maps expose no fields,
                // so this is a bound method value (`MAP.insert`) and
                // refuses — the call through it would be invisible.
                if let Expr::Path(path) = bare(&field.base)
                    && path.path.segments.len() == 1
                    && let Some(map) = COUNTED_MAPS
                        .iter()
                        .find(|name| path.path.segments[0].ident == **name)
                {
                    self.violations.push(format!(
                        "{}: bound counted-map member {map}.{} in counted scope",
                        self.func,
                        member_text(&field.member).unwrap_or_else(|| "?".to_string())
                    ));
                }
                self.voce(&field.base);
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
            // their occurrences record in source order. `Field`
            // routes too: a bound method value nested in a
            // struct/array/tuple must still meet the Field rule.
            Expr::MethodCall(_) | Expr::Call(_) | Expr::Macro(_) | Expr::Field(_) => {
                self.0.voce(node)
            }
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
        if let Some(helper) = super::mention::bpf_helper_name(node)
            && !BPF_HELPER_ALLOWLIST
                .iter()
                .any(|(allowed, _)| *allowed == helper)
        {
            self.0.violations.push(format!(
                "{}: raw helper {helper} in counted scope (not on the helper allowlist)",
                self.0.func
            ));
        }
        syn::visit::visit_path(self, node);
    }
}

/// Walk a `const`/`static` initializer for raw helper paths (a
/// function-pointer alias cannot call, but it can name).
fn walk_init_paths(expr: &Expr, file: &str, violations: &mut Vec<String>) {
    struct InitWalk<'v> {
        violations: &'v mut Vec<String>,
        file: String,
    }
    impl<'ast> syn::visit::Visit<'ast> for InitWalk<'_> {
        fn visit_path(&mut self, node: &'ast syn::Path) {
            if let Some(helper) = super::mention::bpf_helper_name(node)
                && !super::mention::BPF_HELPER_ALLOWLIST
                    .iter()
                    .any(|(allowed, _)| *allowed == helper)
            {
                self.violations.push(format!(
                    "{}: raw helper {helper} in counted scope (not on the helper allowlist)",
                    self.file
                ));
            }
        }
    }
    let mut walk = InitWalk {
        violations,
        file: file.to_string(),
    };
    walk.visit_expr(expr);
}

/// Short kind name of an item for refusal messages.
pub(crate) fn item_kind(item: &Item) -> &'static str {
    match item {
        Item::Fn(_) => "fn",
        Item::Impl(_) => "impl",
        Item::Mod(_) => "mod",
        Item::Trait(_) => "trait",
        Item::Const(_) => "const",
        Item::Static(_) => "static",
        Item::Type(_) => "type",
        Item::Struct(_) => "struct",
        Item::Enum(_) => "enum",
        Item::Union(_) => "union",
        Item::Use(_) => "use",
        Item::ExternCrate(_) => "extern-crate",
        Item::ForeignMod(_) => "foreign-mod",
        Item::Macro(_) => "macro",
        Item::Verbatim(_) => "verbatim",
        _ => "unknown",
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
                    if let Some(name) = super::mention::check_use_tree(&use_.tree) {
                        violations.push(format!(
                            "{file}: use of raw helper {name} in counted scope (not on the helper allowlist)"
                        ));
                    }
                }
                Item::Static(item) => {
                    // Initializers are const, but a function-pointer
                    // alias (`= helpers::bpf_x;`) would name a raw
                    // helper right here.
                    walk_init_paths(&item.expr, file, violations);
                }
                Item::Const(item) => {
                    walk_init_paths(&item.expr, file, violations);
                }
                Item::Type(_) | Item::Struct(_) | Item::Enum(_) | Item::Union(_) => {}
                Item::ExternCrate(_) => {
                    violations.push(format!("{file}: extern crate in counted scope"));
                }
                Item::ForeignMod(_) => {
                    violations.push(format!("{file}: extern block in counted scope"));
                }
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
    let files = super::scope::expanded_bpf_sources(&root);
    let text: &str = files
        .get(INFO_RS)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("scope missing {INFO_RS}"));
    let (census, violations) = census_file(text, "inventory_info.rs", &info_helpers());
    assert!(violations.is_empty(), "lexical violations: {violations:#?}");
    assert_eq!(census, expected_census(), "occurrence census drifted");
}

#[test]
fn counted_bodies_pinned() {
    let root = repo_root();
    let files = super::scope::expanded_bpf_sources(&root);
    let text: &str = files
        .get(INFO_RS)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("scope missing {INFO_RS}"));
    let file: syn::File =
        syn::parse_str(text).unwrap_or_else(|err| panic!("parse inventory_info.rs: {err}"));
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
    let files = super::scope::expanded_bpf_sources(&root);
    let text: &str = files
        .get(MAIN_RS)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("scope missing {MAIN_RS}"));
    let (violations, reserve) = sweep_main(text);
    assert!(violations.is_empty(), "main.rs sweep: {violations:#?}");
    let reserve = reserve.expect("reserve_discovery extracted");
    let bad = verify_reserve_discovery(&reserve);
    assert!(bad.is_empty(), "reserve_discovery pin: {bad:#?}");
    // The reserve body also walks the op rules: the pin proves
    // exactness, the walk proves no smuggled spelling (UFCS,
    // handoff, unallowlisted helper or method) hides inside.
    let mut walk = CensusWalk {
        func: "reserve_discovery".to_string(),
        in_helper: true,
        occs: Vec::new(),
        violations: Vec::new(),
    };
    for stmt in &reserve.block.stmts {
        walk.voces(stmt);
    }
    assert!(
        walk.violations.is_empty(),
        "reserve_discovery walk: {:#?}",
        walk.violations
    );
}

/// Every allowlist entry carries its reason and is exercised by
/// the census: a stale entry (shape gone from the code) fails
/// here rather than lingering as dead permission.
#[test]
fn counted_allowlist_justified() {
    let root = repo_root();
    let files = super::scope::expanded_bpf_sources(&root);
    let text: &str = files
        .get(INFO_RS)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("scope missing {INFO_RS}"));
    let (census, violations) = census_file(text, "inventory_info.rs", &info_helpers());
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
