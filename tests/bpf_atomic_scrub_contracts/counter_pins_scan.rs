//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counter-map pins: units (syn boundaries around lexical mentions) and
//! the check itself. See [`super::counter_pins`] for the policy.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use sha2::{Digest as _, Sha256};
use syn::spanned::Spanned;
use syn::visit::Visit;

use super::counter_pins::*;

#[derive(Default)]
pub(crate) struct Nodes {
    stmts: Vec<(Range<usize>, bool)>,
    fns: Vec<(Range<usize>, String)>,
    items: Vec<Range<usize>>,
    /// `#[map]` statics: (item range, name, type head).
    maps: Vec<(Range<usize>, String, String)>,
}

impl<'ast> Visit<'ast> for Nodes {
    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        let is_let = matches!(stmt, syn::Stmt::Local(_));
        self.stmts.push((stmt.span().byte_range(), is_let));
        syn::visit::visit_stmt(self, stmt);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        self.items.push(item.span().byte_range());
        syn::visit::visit_item(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let name = ident_text(&item.sig.ident);
        self.fns.push((item.span().byte_range(), name));
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        let name = ident_text(&item.sig.ident);
        self.fns.push((item.span().byte_range(), name));
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        let name = ident_text(&item.sig.ident);
        self.fns.push((item.span().byte_range(), name));
        syn::visit::visit_trait_item_fn(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if item.attrs.iter().any(|attr| attr.path().is_ident("map")) {
            let head = match &*item.ty {
                syn::Type::Path(path) => path
                    .path
                    .segments
                    .last()
                    .map(|segment| ident_text(&segment.ident))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            self.maps
                .push((item.span().byte_range(), ident_text(&item.ident), head));
        }
        syn::visit::visit_item_static(self, item);
    }
}

pub(crate) fn innermost<T>(nodes: &[(Range<usize>, T)], at: usize) -> Option<&(Range<usize>, T)> {
    nodes
        .iter()
        .filter(|(range, _)| range.contains(&at))
        .min_by_key(|(range, _)| range.len())
}

/// One pinned map mention and its three candidate units.
#[derive(Clone, Debug)]
pub(crate) struct Mention {
    pub(crate) map: String,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) func: String,
    /// `(unit, range, normalized text, is a let statement)`, finest first.
    pub(crate) units: Vec<(Unit, Range<usize>, String, bool)>,
}

/// Per file: the parse, the mentions and the lexical spelling refusals.
pub(crate) struct FileScan {
    pub(crate) mentions: Vec<Mention>,
    pub(crate) maps: Vec<(Range<usize>, String, String)>,
    /// `fn NAME` definitions of local ops: (name, normalized fn text).
    pub(crate) op_defs: Vec<(String, String)>,
    pub(crate) refusals: Vec<Refusal>,
}

pub(crate) fn refusal(
    reason: Reason,
    file: &str,
    line: usize,
    map: &str,
    func: &str,
    detail: String,
) -> Refusal {
    Refusal {
        reason,
        file: file.to_string(),
        line,
        map: map.to_string(),
        func: func.to_string(),
        detail,
    }
}

/// The lexical pass: mentions, op spellings, renames and `other`-map
/// mutable lookups, at every group depth.
pub(crate) struct Lex<'a> {
    file: &'a str,
    pinned: &'a BTreeSet<String>,
    other: &'a BTreeSet<String>,
    found: Vec<(String, usize, usize)>,
    def_offsets: Vec<(String, usize)>,
    refusals: Vec<Refusal>,
}

impl Lex<'_> {
    fn walk(&mut self, trees: &[TokenTree]) {
        for (at, tree) in trees.iter().enumerate() {
            let ident = match tree {
                TokenTree::Group(group) => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    self.walk(&inner);
                    continue;
                }
                TokenTree::Ident(ident) => ident,
                _ => continue,
            };
            let name = ident_text(ident);
            let line = ident.span().start().line;
            let prev = at.checked_sub(1).map(|index| &trees[index]);
            let after_fn = is_ident(prev, "fn");
            let renamed = is_ident(prev, "as")
                || (is_punct(prev, '!') && at >= 2 && is_ident(trees.get(at - 2), "macro_rules"));
            if self.pinned.contains(&name) {
                self.found
                    .push((name.clone(), ident.span().byte_range().start, line));
            }
            if self.other.contains(&name)
                && is_punct(trees.get(at + 1), '.')
                && is_ident(trees.get(at + 2), "get_ptr_mut")
            {
                self.refusals.push(refusal(
                    Reason::ClassViolation,
                    self.file,
                    line,
                    &name,
                    "",
                    format!("{name}.get_ptr_mut on an `other` map"),
                ));
            }
            let trusted = BASE_CALLS.contains(&name.as_str())
                || FLAG_CALLS.contains(&name.as_str())
                || INIT_CALLS.contains(&name.as_str())
                || INTRINSIC_OPS.contains(&name.as_str())
                || LOCAL_OPS.contains(&name.as_str());
            if trusted && (renamed || (after_fn && !LOCAL_OPS.contains(&name.as_str()))) {
                self.refusals.push(refusal(
                    Reason::Shadowed,
                    self.file,
                    line,
                    "",
                    "",
                    format!("definition or rename of trusted call {name}"),
                ));
                continue;
            }
            if LOCAL_OPS.contains(&name.as_str()) {
                let called = matches!(trees.get(at + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis);
                if after_fn {
                    self.def_offsets
                        .push((name.clone(), ident.span().byte_range().start));
                } else if !called {
                    self.refusals.push(refusal(
                        Reason::OpSpelling,
                        self.file,
                        line,
                        "",
                        "",
                        format!("{name} used other than as a direct call"),
                    ));
                }
            }
            if INTRINSIC_OPS.contains(&name.as_str()) {
                let path = at >= 6
                    && is_ident(trees.get(at - 6), "core")
                    && is_punct(trees.get(at - 5), ':')
                    && is_punct(trees.get(at - 4), ':')
                    && is_ident(trees.get(at - 3), "intrinsics")
                    && is_punct(trees.get(at - 2), ':')
                    && is_punct(trees.get(at - 1), ':');
                if !path {
                    self.refusals.push(refusal(
                        Reason::OpSpelling,
                        self.file,
                        line,
                        "",
                        "",
                        format!("{name} not spelled core::intrinsics::{name}"),
                    ));
                }
            }
        }
    }
}

pub(crate) fn scan_file(
    file: &str,
    text: &str,
    pinned: &BTreeSet<String>,
    other: &BTreeSet<String>,
) -> FileScan {
    let parse_error = |line: usize, err: String| FileScan {
        mentions: Vec::new(),
        maps: Vec::new(),
        op_defs: Vec::new(),
        refusals: vec![refusal(Reason::ParseError, file, line, "", "", err)],
    };
    let parsed = match syn::parse_file(text) {
        Ok(parsed) => parsed,
        Err(err) => return parse_error(err.span().start().line, err.to_string()),
    };
    let tokens: TokenStream = text.parse().expect("syn parsed the same text");
    let mut nodes = Nodes::default();
    nodes.visit_file(&parsed);
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut lex = Lex {
        file,
        pinned,
        other,
        found: Vec::new(),
        def_offsets: Vec::new(),
        refusals: Vec::new(),
    };
    lex.walk(&trees);
    let slice = |range: &Range<usize>| normalize_text(&text[range.clone()]);
    let items: Vec<(Range<usize>, ())> = nodes
        .items
        .iter()
        .map(|range| (range.clone(), ()))
        .collect();
    let mut mentions = Vec::new();
    for (map, at, line) in lex.found {
        let func = innermost(&nodes.fns, at).map(|(_, name)| name.clone());
        let mut units = Vec::new();
        // A statement unit only inside a fn body: statements of a
        // fn-local item belong to that item's own fn.
        if let Some((range, is_let)) = innermost(&nodes.stmts, at)
            && func.is_some()
        {
            units.push((Unit::Stmt, range.clone(), slice(range), *is_let));
        }
        if let Some((range, _)) = innermost(&nodes.fns, at) {
            units.push((Unit::Fn, range.clone(), slice(range), false));
        }
        if let Some((range, ())) = innermost(&items, at) {
            units.push((Unit::Item, range.clone(), slice(range), false));
        }
        mentions.push(Mention {
            map,
            file: file.to_string(),
            line,
            func: func.unwrap_or_default(),
            units,
        });
    }
    let op_defs = lex
        .def_offsets
        .iter()
        .filter_map(|(name, at)| {
            innermost(&nodes.fns, *at).map(|(range, _)| (name.clone(), slice(range)))
        })
        .collect();
    FileScan {
        mentions,
        maps: nodes.maps,
        op_defs,
        refusals: lex.refusals,
    }
}

/// Short file name relative to `crates/ebpf/src`.
pub(crate) fn short(path: &str) -> &str {
    path.strip_prefix(SRC_PREFIX).unwrap_or(path)
}

/// Everything the checker derives from the sources, for the controls.
pub(crate) fn mentions(files: &BTreeMap<String, String>, table: &Table) -> Vec<Mention> {
    let (pinned, other) = map_names(table);
    files
        .iter()
        .flat_map(|(path, text)| scan_file(short(path), text, &pinned, &other).mentions)
        .collect()
}

pub(crate) fn map_names(table: &Table) -> (BTreeSet<String>, BTreeSet<String>) {
    let pinned = table
        .maps
        .iter()
        .filter(|map| map.class != Class::Other)
        .map(|map| map.name.clone())
        .collect();
    let other = table
        .maps
        .iter()
        .filter(|map| map.class == Class::Other)
        .map(|map| map.name.clone())
        .collect();
    (pinned, other)
}

/// Thread-state pointers can outlive a statement. Bind every access to
/// the complete normalized enclosing item and retain its multiplicity.
fn state_items(map: &str, mentions: &[Mention]) -> Vec<String> {
    let mut items = BTreeMap::new();
    for mention in mentions.iter().filter(|m| m.map == map) {
        let (_, _, text, _) = mention
            .units
            .iter()
            .find(|(unit, ..)| *unit == Unit::Item)
            .expect("a thread-state map mention needs an enclosing item");
        let digest: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let key = (&mention.file, &mention.func, digest);
        *items.entry(key).or_insert(0usize) += 1;
    }
    items
        .into_iter()
        .map(|((file, func, digest), count)| format!("{file}:{func}:{count}:{digest}"))
        .collect()
}

/// The checker: every refusal for these sources under this table.
pub(crate) fn check(files: &BTreeMap<String, String>, table: &Table) -> Vec<Refusal> {
    let (pinned, other) = map_names(table);
    let mut out = Vec::new();
    let mut all_mentions = Vec::new();
    // Both slot widths declare INTERNAL under disjoint cfgs. Keep every
    // declaration so that all heads and both item pins are checked.
    let mut statics = BTreeSet::new();
    let mut op_defs: Vec<(String, String, String)> = Vec::new();
    for (path, text) in files {
        let file = short(path);
        let scan = scan_file(file, text, &pinned, &other);
        out.extend(scan.refusals);
        all_mentions.extend(scan.mentions);
        for (range, name, head) in scan.maps {
            statics.insert((file.to_string(), name, head, range.start));
        }
        for (name, text) in scan.op_defs {
            op_defs.push((file.to_string(), name, text));
        }
    }
    // Maps: exact set equality, and `other` stays out of the class.
    let mut rows = BTreeMap::new();
    for row in &table.maps {
        let key = (row.file.clone(), row.name.clone());
        if rows.insert(key, row).is_some() {
            out.push(refusal(
                Reason::ClassViolation,
                &row.file,
                0,
                &row.name,
                "",
                "duplicate map classification".into(),
            ));
        }
    }
    for (file, name, head, _) in &statics {
        match rows.get(&(file.clone(), name.clone())) {
            None => out.push(refusal(Reason::UnknownMap, file, 0, name, "", head.clone())),
            Some(row) if row.class == Class::Other && head.starts_with("PerCpu") => {
                out.push(refusal(
                    Reason::ClassViolation,
                    file,
                    0,
                    name,
                    "",
                    format!("`other` map of type {head}"),
                ))
            }
            Some(row)
                if row.class == Class::ThreadState
                    && (head != "HashMap"
                        || !matches!(name.as_str(), "NEST" | "EVIDENCE_START")) =>
            {
                out.push(refusal(
                    Reason::ClassViolation,
                    file,
                    0,
                    name,
                    "",
                    format!("unexpected thread-state map {name} of type {head}"),
                ));
            }
            Some(_) => {}
        }
    }
    let mut state_maps = BTreeSet::new();
    for (key, row) in &rows {
        if !statics
            .iter()
            .any(|(file, name, ..)| file == &key.0 && name == &key.1)
        {
            out.push(refusal(
                Reason::StaleMap,
                &key.0,
                0,
                &key.1,
                "",
                String::new(),
            ));
        }
        if row.class == Class::ThreadState {
            state_maps.insert(row.name.as_str());
            let actual = state_items(&row.name, &all_mentions);
            if actual.is_empty() || actual != row.state_items {
                out.push(refusal(
                    Reason::UnpinnedUnit,
                    &row.file,
                    0,
                    &row.name,
                    "",
                    format!("state_items = {actual:?}"),
                ));
            }
        } else if !row.state_items.is_empty() {
            out.push(refusal(
                Reason::StalePin,
                &row.file,
                0,
                &row.name,
                "",
                "state_items requires a thread-state map".into(),
            ));
        }
    }
    // Ops: one definition each, with the pinned text.
    for op in &table.ops {
        let defs: Vec<&(String, String, String)> = op_defs
            .iter()
            .filter(|(_, name, _)| *name == op.name)
            .collect();
        let exact = defs.len() == 1 && defs[0].0 == op.file && defs[0].2 == op.text;
        if !exact {
            let detail = defs
                .iter()
                .map(|(file, _, text)| format!("{file}: {text}"))
                .collect::<Vec<_>>()
                .join(" | ");
            out.push(refusal(
                Reason::OpChanged,
                &op.file,
                0,
                "",
                &op.name,
                detail,
            ));
        }
        // The predicate runs on the source, so re-pinning a plain store
        // into the op row cannot make it pass.
        for (file, _, text) in &defs {
            if facts_of(text).stores.iter().any(|store| !store.is_local()) {
                out.push(refusal(
                    Reason::OpChanged,
                    file,
                    0,
                    "",
                    &op.name,
                    "op stores plainly".to_string(),
                ));
            }
        }
    }
    for name in LOCAL_OPS {
        if !table.ops.iter().any(|op| op.name == *name) {
            out.push(refusal(
                Reason::OpChanged,
                "",
                0,
                "",
                name,
                "local op without a pin".to_string(),
            ));
        }
    }
    // Pins: each mention claimed by the finest matching row.
    let mut claims: Vec<BTreeSet<(String, usize)>> = vec![BTreeSet::new(); table.pins.len()];
    let mut let_units: Vec<bool> = vec![false; table.pins.len()];
    for mention in &all_mentions {
        if state_maps.contains(mention.map.as_str()) {
            // These have already been checked as whole items above.
            continue;
        }
        let claimed = mention
            .units
            .iter()
            .find_map(|(unit, range, text, is_let)| {
                let func = if *unit == Unit::Item {
                    ""
                } else {
                    mention.func.as_str()
                };
                table
                    .pins
                    .iter()
                    .position(|row| {
                        row.map == mention.map
                            && row.file == mention.file
                            && row.func == func
                            && row.unit == *unit
                            && row.text == *text
                    })
                    .map(|index| (index, range.start, *is_let))
            });
        match claimed {
            Some((index, start, is_let)) => {
                claims[index].insert((mention.file.clone(), start));
                let_units[index] |= is_let;
            }
            None => out.push(refusal(
                Reason::UnpinnedUnit,
                &mention.file,
                mention.line,
                &mention.map,
                &mention.func,
                mention
                    .units
                    .first()
                    .map(|unit| unit.2.clone())
                    .unwrap_or_default(),
            )),
        }
    }
    for (index, row) in table.pins.iter().enumerate() {
        let found = claims[index].len();
        if found == 0 {
            out.push(refusal(
                Reason::StalePin,
                &row.file,
                0,
                &row.map,
                &row.func,
                row.text.clone(),
            ));
            continue;
        }
        if found != row.count {
            out.push(refusal(
                Reason::CountMismatch,
                &row.file,
                0,
                &row.map,
                &row.func,
                format!("{found} units, row states {}", row.count),
            ));
        }
        let map = table
            .maps
            .iter()
            .find(|map| map.name == row.map && map.class != Class::Other);
        let decl_ok = row.unit == Unit::Item
            && claims[index].iter().all(|(_, start)| {
                statics
                    .iter()
                    .any(|(file, name, _, at)| file == &row.file && name == &row.map && start == at)
            });
        for (reason, detail) in kind_faults(row, map, let_units[index], decl_ok) {
            out.push(refusal(reason, &row.file, 0, &row.map, &row.func, detail));
        }
    }
    out.sort();
    out
}
