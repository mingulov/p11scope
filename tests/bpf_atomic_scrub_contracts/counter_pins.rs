//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counter-map access pins: the Rust half of the BPF atomicity policy.
//!
//! Not a semantic walker. Every access to a counter map is frozen in a
//! checked-in table (`tests/bpf_counter_pins.toml`), so no edit to one can
//! pass without a reviewed table change, and each pinned unit must satisfy
//! the closed predicate of its access kind:
//!
//! - **maps**: every `#[map]` static under `crates/ebpf/src` has a row
//!   (`counter`, `flag`, `thread-state` or `other`, with a reason). An `other` map may not
//!   have a per-CPU type and may not be reached through `get_ptr_mut`, so a
//!   new counter map cannot be filed out of scope. The two thread-keyed
//!   state machines update rows in place. Every item that mentions one
//!   is pinned in full, including its declaration and its call context.
//! - **pins**: every token mention of a counter/flag map ident (raw idents
//!   normalized; comments and strings are never tokens) belongs to a unit:
//!   the innermost statement around it, or the enclosing fn or item when a
//!   pin row asks for the coarser unit. A row pins `(map, file, fn, unit,
//!   exact normalized text)` and how many such units exist. An unpinned
//!   mention, a stale row and a different unit count all refuse, so a
//!   changed operand, a moved, duplicated or new statement fails.
//! - **kinds** (closed set, checked on the pinned text): `decl` (the map's
//!   own static), `atomic` (at least one atomic op), `flag`
//!   (`write_volatile(1)` on a flag map), `init` (`insert` with
//!   `BPF_NOEXIST`) and `import` (a plain `use path::MAP;`). No kind
//!   admits a plain or compound assignment to a place (only a bare local
//!   may be assigned, plus a store to a field the map row names as
//!   non-counter whose right side does not read the pointer), a call
//!   outside the kind's closed set plus the row's reviewed `calls`, or a
//!   statement-unit `let` (its pointer would outlive the pinned text).
//! - **ops**: the local atomic ops (`counter_add`, `counter_max`) are
//!   pinned whole and defined exactly once; they and the intrinsics may
//!   only be spelled as a definition or a direct call
//!   (`core::intrinsics::` for intrinsics). No trusted call name may be
//!   redefined or imported under a rename.
//!
//! Every refusal is a typed [`Refusal`] with a [`Reason`]; tests compare
//! reasons exactly. Native C is covered by the C site table
//! ([`super::c_entry`]). Units and the check are in
//! [`super::counter_pins_scan`]; RED controls, Rust and native C, in
//! [`super::counter_pins_red`].

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

pub(crate) const TABLE_PATH: &str = "tests/bpf_counter_pins.toml";
pub(crate) const SRC_PREFIX: &str = "crates/ebpf/src/";

/// Calls every non-decl kind may make: the lookup and pattern plumbing.
pub(crate) const BASE_CALLS: &[&str] = &["Some", "get_ptr_mut", "addr_of_mut"];
/// Local atomic ops: pinned whole in `[[op]]` rows, called directly.
pub(crate) const LOCAL_OPS: &[&str] = &["counter_add", "counter_max"];
/// Compiler atomic intrinsics, spelled `core::intrinsics::NAME` only.
pub(crate) const INTRINSIC_OPS: &[&str] = &["atomic_xadd", "atomic_cxchg"];
/// Extra calls of the `flag` and `init` kinds.
pub(crate) const FLAG_CALLS: &[&str] = &["write_volatile"];
pub(crate) const INIT_CALLS: &[&str] = &["insert", "is_ok"];
/// Keywords that may precede a parenthesized group without calling.
pub(crate) const KEYWORDS: &[&str] = &[
    "if", "while", "match", "return", "in", "as", "let", "else", "mut", "ref", "move", "unsafe",
    "loop", "for", "break", "continue", "impl", "dyn", "where", "fn", "pub", "crate", "super",
];

/// Why the checker refused. Stable: RED controls compare these exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Reason {
    /// A source file does not parse: the checker cannot see it.
    ParseError,
    /// A `#[map]` static without a map row.
    UnknownMap,
    /// A map row naming no `#[map]` static.
    StaleMap,
    /// Conflicting map rows, an invalid thread-state map, or an `other`
    /// map with a per-CPU type or a `get_ptr_mut` access.
    ClassViolation,
    /// A counter/flag map mention no pin row matches.
    UnpinnedUnit,
    /// A pin row matching no unit.
    StalePin,
    /// A pin row matching a different number of units than it states.
    CountMismatch,
    /// A statement unit that is a `let`: the pointer outlives the pin.
    LetEscape,
    /// A compound assignment (`+=`, `|=`, ...).
    CompoundAssign,
    /// A plain assignment outside a binding and the non-counter fields.
    PlainAssign,
    /// A call outside the kind's closed set and the row's calls.
    UnlistedCall,
    /// An `atomic` unit without an atomic op.
    NoAtomicOp,
    /// A `flag` unit on a non-flag map or writing a value other than 1.
    BadFlagWrite,
    /// An `init` unit without `BPF_NOEXIST`.
    NoNoexist,
    /// A `decl` row whose unit is not the map's own static.
    BadDecl,
    /// An `import` row that is not a plain `use path::MAP;`.
    BadImport,
    /// A local atomic op not defined exactly once with its pinned text.
    OpChanged,
    /// An atomic-op ident spelled other than a definition or direct call.
    OpSpelling,
    /// A trusted call name redefined or imported under a rename.
    Shadowed,
}

/// One refusal as a typed record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Refusal {
    pub(crate) reason: Reason,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) map: String,
    pub(crate) func: String,
    pub(crate) detail: String,
}

impl Refusal {
    pub(crate) fn display(&self) -> String {
        format!(
            "{}:{}: {:?} [{} in {}]: {}",
            self.file, self.line, self.reason, self.map, self.func, self.detail
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Counter,
    Flag,
    ThreadState,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unit {
    Stmt,
    Fn,
    Item,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Decl,
    Atomic,
    Flag,
    Init,
    Import,
}

#[derive(Clone, Debug)]
pub(crate) struct MapRow {
    pub(crate) name: String,
    pub(crate) file: String,
    pub(crate) class: Class,
    pub(crate) plain_fields: Vec<String>,
    pub(crate) state_items: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct OpRow {
    pub(crate) name: String,
    pub(crate) file: String,
    pub(crate) text: String,
}

#[derive(Clone, Debug)]
pub(crate) struct PinRow {
    pub(crate) map: String,
    pub(crate) file: String,
    pub(crate) func: String,
    pub(crate) unit: Unit,
    pub(crate) kind: Kind,
    pub(crate) count: usize,
    pub(crate) calls: Vec<String>,
    pub(crate) text: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Table {
    pub(crate) maps: Vec<MapRow>,
    pub(crate) ops: Vec<OpRow>,
    pub(crate) pins: Vec<PinRow>,
}

// ---------------------------------------------------------------------------
// Table loading: strict schema, every key known, every reason one line.
// ---------------------------------------------------------------------------

pub(crate) fn field<'a>(row: &'a toml::Table, key: &str, what: &str) -> &'a str {
    match row.get(key) {
        Some(toml::Value::String(text)) => text,
        other => panic!("{TABLE_PATH}: {what} needs string {key}, got {other:?}"),
    }
}

pub(crate) fn strings(row: &toml::Table, key: &str, what: &str) -> Vec<String> {
    match row.get(key) {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                toml::Value::String(text) => text.clone(),
                other => panic!("{TABLE_PATH}: {what} {key} holds {other:?}"),
            })
            .collect(),
        other => panic!("{TABLE_PATH}: {what} {key} must be a string array, got {other:?}"),
    }
}

pub(crate) fn rows<'a>(doc: &'a toml::Table, key: &str, allowed: &[&str]) -> Vec<&'a toml::Table> {
    let Some(toml::Value::Array(items)) = doc.get(key) else {
        panic!("{TABLE_PATH}: needs array {key}");
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let row = item
                .as_table()
                .unwrap_or_else(|| panic!("{TABLE_PATH}: {key}[{index}] is not a table"));
            for name in row.keys() {
                assert!(
                    allowed.contains(&name.as_str()),
                    "{TABLE_PATH}: {key}[{index}] unknown key {name:?}"
                );
            }
            row
        })
        .collect()
}

pub(crate) fn parse_table(text: &str) -> Table {
    let doc: toml::Table = text
        .parse()
        .unwrap_or_else(|err| panic!("parse {TABLE_PATH}: {err}"));
    for key in doc.keys() {
        assert!(
            ["map", "op", "pin"].contains(&key.as_str()),
            "{TABLE_PATH}: unknown top-level key {key:?}"
        );
    }
    let mut table = Table::default();
    for row in rows(
        &doc,
        "map",
        &[
            "name",
            "file",
            "class",
            "plain_fields",
            "reason",
            "state_items",
        ],
    ) {
        let reason = field(row, "reason", "map");
        assert!(
            !reason.trim().is_empty() && !reason.contains('\n'),
            "{TABLE_PATH}: map {row:?} needs a one-line reason"
        );
        let class = match field(row, "class", "map") {
            "counter" => Class::Counter,
            "flag" => Class::Flag,
            "thread-state" => Class::ThreadState,
            "other" => Class::Other,
            other => panic!("{TABLE_PATH}: unknown map class {other:?}"),
        };
        table.maps.push(MapRow {
            name: field(row, "name", "map").to_string(),
            file: field(row, "file", "map").to_string(),
            class,
            plain_fields: strings(row, "plain_fields", "map"),
            state_items: strings(row, "state_items", "map"),
        });
    }
    for row in rows(&doc, "op", &["name", "file", "text"]) {
        table.ops.push(OpRow {
            name: field(row, "name", "op").to_string(),
            file: field(row, "file", "op").to_string(),
            text: field(row, "text", "op").to_string(),
        });
    }
    let pin_keys = [
        "map", "file", "fn", "unit", "kind", "count", "calls", "text",
    ];
    for row in rows(&doc, "pin", &pin_keys) {
        let unit = match row.get("unit") {
            None => Unit::Stmt,
            Some(toml::Value::String(text)) => match text.as_str() {
                "stmt" => Unit::Stmt,
                "fn" => Unit::Fn,
                "item" => Unit::Item,
                other => panic!("{TABLE_PATH}: unknown unit {other:?}"),
            },
            other => panic!("{TABLE_PATH}: bad unit {other:?}"),
        };
        let kind = match field(row, "kind", "pin") {
            "decl" => Kind::Decl,
            "atomic" => Kind::Atomic,
            "flag" => Kind::Flag,
            "init" => Kind::Init,
            "import" => Kind::Import,
            other => panic!("{TABLE_PATH}: unknown kind {other:?}"),
        };
        let count = match row.get("count") {
            None => 1,
            Some(toml::Value::Integer(count)) if *count >= 1 => *count as usize,
            other => panic!("{TABLE_PATH}: bad count {other:?}"),
        };
        table.pins.push(PinRow {
            map: field(row, "map", "pin").to_string(),
            file: field(row, "file", "pin").to_string(),
            func: field(row, "fn", "pin").to_string(),
            unit,
            kind,
            count,
            calls: strings(row, "calls", "pin"),
            text: field(row, "text", "pin").to_string(),
        });
    }
    table
}

pub(crate) fn load_table() -> Table {
    parse_table(&super::read_source(&super::repo_root(), TABLE_PATH))
}

// ---------------------------------------------------------------------------
// Tokens: normalized text and the facts the kinds decide from.
// ---------------------------------------------------------------------------

/// A raw identifier names the same item: `r#X` is `X`.
pub(crate) fn ident_text(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map(str::to_string).unwrap_or(text)
}

pub(crate) fn is_punct(tree: Option<&TokenTree>, ch: char) -> bool {
    matches!(tree, Some(TokenTree::Punct(punct)) if punct.as_char() == ch)
}

pub(crate) fn is_ident(tree: Option<&TokenTree>, name: &str) -> bool {
    matches!(tree, Some(TokenTree::Ident(ident)) if ident_text(ident) == name)
}

/// Length of the attribute starting at `at` (`# [..]` or `# ! [..]`), if any.
pub(crate) fn attribute_len(trees: &[TokenTree], at: usize) -> Option<usize> {
    if !is_punct(trees.get(at), '#') {
        return None;
    }
    let bracket = |tree: Option<&TokenTree>| matches!(tree, Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket);
    if bracket(trees.get(at + 1)) {
        Some(2)
    } else if is_punct(trees.get(at + 1), '!') && bracket(trees.get(at + 2)) {
        Some(3)
    } else {
        None
    }
}

pub(crate) fn is_doc_attribute(trees: &[TokenTree], at: usize, len: usize) -> bool {
    match &trees[at + len - 1] {
        TokenTree::Group(group) => is_ident(group.stream().into_iter().next().as_ref(), "doc"),
        _ => false,
    }
}

/// Canonical text: tokens joined by single spaces, joint punctuation
/// glued, raw idents normalized and doc attributes dropped. Comments are
/// never tokens, so prose edits do not churn a pin.
pub(crate) fn normalize(stream: TokenStream) -> String {
    fn render(stream: TokenStream, out: &mut String, glue: &mut bool) {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        let mut at = 0;
        while at < trees.len() {
            if let Some(len) = attribute_len(&trees, at)
                && is_doc_attribute(&trees, at, len)
            {
                at += len;
                continue;
            }
            if !out.is_empty() && !*glue {
                out.push(' ');
            }
            *glue = false;
            match &trees[at] {
                TokenTree::Group(group) => {
                    let (open, close) = match group.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::None => ("", ""),
                    };
                    out.push_str(open);
                    render(group.stream(), out, glue);
                    out.push(' ');
                    out.push_str(close);
                }
                TokenTree::Ident(ident) => out.push_str(&ident_text(ident)),
                TokenTree::Punct(punct) => {
                    out.push(punct.as_char());
                    *glue = punct.spacing() == Spacing::Joint;
                }
                TokenTree::Literal(literal) => out.push_str(&literal.to_string()),
            }
            at += 1;
        }
    }
    let mut out = String::new();
    render(stream, &mut out, &mut false);
    out
}

pub(crate) fn normalize_text(text: &str) -> String {
    normalize(text.parse().expect("a parsed node re-lexes"))
}

/// An assignment `lhs OP rhs` at one token level (`=`, `+=`, ...).
pub(crate) struct Store {
    pub(crate) op: String,
    pub(crate) lhs: Vec<TokenTree>,
    pub(crate) rhs: Vec<TokenTree>,
}

impl Store {
    /// A bare identifier on the left assigns a local (or a static), never
    /// memory behind a map-value pointer, which needs a deref, field or
    /// index place.
    pub(crate) fn is_local(&self) -> bool {
        matches!(self.lhs.as_slice(), [TokenTree::Ident(_)])
    }
}

#[derive(Default)]
pub(crate) struct Facts {
    pub(crate) stores: Vec<Store>,
    /// Called names (fn, method, tuple constructor or macro) with the
    /// normalized argument text.
    calls: Vec<(String, String)>,
    idents: BTreeSet<String>,
}

/// After `name :: <`, the index past the matching `>`.
pub(crate) fn skip_turbofish(trees: &[TokenTree], at: usize) -> Option<usize> {
    if !(is_punct(trees.get(at), ':') && is_punct(trees.get(at + 1), ':')) {
        return None;
    }
    if !is_punct(trees.get(at + 2), '<') {
        return None;
    }
    let mut depth = 0usize;
    let mut index = at + 2;
    while let Some(tree) = trees.get(index) {
        if let TokenTree::Punct(punct) = tree {
            match punct.as_char() {
                '<' => depth += 1,
                '>' if !is_punct(trees.get(index.wrapping_sub(1)), '-') => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(index + 1);
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    None
}

pub(crate) fn collect_facts(trees: &[TokenTree], facts: &mut Facts) {
    let mut binder_open = false;
    let mut stmt_start = 0;
    let mut at = 0;
    while at < trees.len() {
        if let Some(len) = attribute_len(trees, at) {
            at += len;
            continue;
        }
        match &trees[at] {
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_facts(&inner, facts);
            }
            TokenTree::Ident(ident) => {
                let name = ident_text(ident);
                facts.idents.insert(name.clone());
                let defined = at > 0 && is_ident(trees.get(at - 1), "fn");
                if ["let", "type", "static", "const"].contains(&name.as_str()) {
                    binder_open = true;
                } else if !KEYWORDS.contains(&name.as_str()) && !defined {
                    let args_at = if is_punct(trees.get(at + 1), '!') {
                        Some(at + 2)
                    } else {
                        Some(skip_turbofish(trees, at + 1).unwrap_or(at + 1))
                    };
                    if let Some(TokenTree::Group(args)) = args_at.and_then(|index| trees.get(index))
                        && (args.delimiter() == Delimiter::Parenthesis
                            || is_punct(trees.get(at + 1), '!'))
                    {
                        facts.calls.push((name, normalize(args.stream())));
                    }
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => {
                binder_open = false;
                stmt_start = at + 1;
            }
            TokenTree::Punct(punct) if punct.as_char() == '=' => {
                let joint_prev = match at.checked_sub(1).map(|index| &trees[index]) {
                    Some(TokenTree::Punct(prev)) if prev.spacing() == Spacing::Joint => {
                        Some(prev.as_char())
                    }
                    _ => None,
                };
                let starts_pair = punct.spacing() == Spacing::Joint
                    && (is_punct(trees.get(at + 1), '=') || is_punct(trees.get(at + 1), '>'));
                let end = trees[at + 1..]
                    .iter()
                    .position(|tree| is_punct(Some(tree), ';'))
                    .map_or(trees.len(), |offset| at + 1 + offset);
                let mut store = |op: String, op_len: usize| {
                    facts.stores.push(Store {
                        op,
                        lhs: trees[stmt_start..(at + 1 - op_len).max(stmt_start)].to_vec(),
                        rhs: trees[at + 1..end].to_vec(),
                    });
                };
                match joint_prev {
                    Some('=' | '!') => {}
                    Some(ch @ ('<' | '>')) => {
                        let doubled = at >= 2
                            && matches!(&trees[at - 2], TokenTree::Punct(p) if p.as_char() == ch && p.spacing() == Spacing::Joint);
                        if doubled {
                            store(format!("{ch}{ch}="), 3);
                        }
                    }
                    Some(ch) => store(format!("{ch}="), 2),
                    None if starts_pair => {}
                    None if binder_open => binder_open = false,
                    None => store("=".to_string(), 1),
                }
            }
            _ => {}
        }
        at += 1;
    }
}

pub(crate) fn facts_of(text: &str) -> Facts {
    let trees: Vec<TokenTree> = text
        .parse::<TokenStream>()
        .expect("pinned text lexes")
        .into_iter()
        .collect();
    let mut facts = Facts::default();
    collect_facts(&trees, &mut facts);
    facts
}

/// `( * P ) . FIELD` with FIELD in `fields`: the pointer ident `P`.
pub(crate) fn plain_field_store(lhs: &[TokenTree], fields: &[String]) -> Option<String> {
    let [
        TokenTree::Group(group),
        TokenTree::Punct(dot),
        TokenTree::Ident(field),
    ] = lhs
    else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis
        || dot.as_char() != '.'
        || !fields.contains(&ident_text(field))
    {
        return None;
    }
    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    match inner.as_slice() {
        [TokenTree::Punct(star), TokenTree::Ident(pointer)] if star.as_char() == '*' => {
            Some(ident_text(pointer))
        }
        _ => None,
    }
}

pub(crate) fn stream_has_ident(trees: &[TokenTree], name: &str) -> bool {
    trees.iter().any(|tree| match tree {
        TokenTree::Ident(ident) => ident_text(ident) == name,
        TokenTree::Group(group) => {
            stream_has_ident(&group.stream().into_iter().collect::<Vec<_>>(), name)
        }
        _ => false,
    })
}

/// `use a::b::MAP;` (attributes aside): no rename, glob or group, so the
/// import adds no new name for the map.
pub(crate) fn plain_import(text: &str, map: &str) -> bool {
    let trees: Vec<TokenTree> = text
        .parse::<TokenStream>()
        .expect("pinned text lexes")
        .into_iter()
        .collect();
    let mut at = 0;
    while let Some(len) = attribute_len(&trees, at) {
        at += len;
    }
    let body = &trees[at..];
    let simple = body.iter().all(|tree| match tree {
        TokenTree::Ident(ident) => ident_text(ident) != "as",
        TokenTree::Punct(punct) => matches!(punct.as_char(), ':' | ';'),
        _ => false,
    });
    simple
        && is_ident(body.first(), "use")
        && body.len() >= 3
        && is_ident(body.get(body.len() - 2), map)
        && is_punct(body.last(), ';')
}

/// The kind predicate over one pinned unit: every fault, as reasons with
/// a detail.
pub(crate) fn kind_faults(
    row: &PinRow,
    map: Option<&MapRow>,
    is_let_stmt: bool,
    decl_ok: bool,
) -> Vec<(Reason, String)> {
    let mut faults = Vec::new();
    if row.kind == Kind::Decl {
        if !decl_ok {
            faults.push((Reason::BadDecl, row.text.clone()));
        }
        return faults;
    }
    if row.kind == Kind::Import {
        if !plain_import(&row.text, &row.map) || row.unit != Unit::Item {
            faults.push((Reason::BadImport, row.text.clone()));
        }
        return faults;
    }
    let facts = facts_of(&row.text);
    let plain_fields = map.map(|map| map.plain_fields.clone()).unwrap_or_default();
    for store in &facts.stores {
        let field = store.op == "="
            && plain_field_store(&store.lhs, &plain_fields)
                .is_some_and(|pointer| !stream_has_ident(&store.rhs, &pointer));
        if store.is_local() || field {
            continue;
        }
        let lhs: TokenStream = store.lhs.iter().cloned().collect();
        let detail = format!("{} {}", normalize(lhs), store.op);
        let reason = if store.op == "=" {
            Reason::PlainAssign
        } else {
            Reason::CompoundAssign
        };
        faults.push((reason, detail));
    }
    if row.unit == Unit::Stmt && is_let_stmt {
        faults.push((Reason::LetEscape, row.text.clone()));
    }
    let extra: &[&str] = match row.kind {
        Kind::Atomic => &[],
        Kind::Flag => FLAG_CALLS,
        Kind::Init => INIT_CALLS,
        Kind::Decl | Kind::Import => unreachable!(),
    };
    let is_op = |name: &str| LOCAL_OPS.contains(&name) || INTRINSIC_OPS.contains(&name);
    for (name, _) in &facts.calls {
        let listed = BASE_CALLS.contains(&name.as_str())
            || extra.contains(&name.as_str())
            || (row.kind == Kind::Atomic && is_op(name))
            || row.calls.contains(name);
        if !listed {
            faults.push((Reason::UnlistedCall, name.clone()));
        }
    }
    match row.kind {
        Kind::Atomic if !facts.calls.iter().any(|(name, _)| is_op(name)) => {
            faults.push((Reason::NoAtomicOp, row.text.clone()));
        }
        Kind::Flag => {
            if map.map(|map| map.class) != Some(Class::Flag) {
                faults.push((
                    Reason::BadFlagWrite,
                    format!("{} is not a flag map", row.map),
                ));
            }
            for (name, args) in &facts.calls {
                if name == "write_volatile" && args != "1" {
                    faults.push((Reason::BadFlagWrite, format!("write_volatile({args})")));
                }
            }
        }
        Kind::Init if !facts.idents.contains("BPF_NOEXIST") => {
            faults.push((Reason::NoNoexist, row.text.clone()));
        }
        _ => {}
    }
    faults
}
